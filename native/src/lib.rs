// The login sequence follows himmelblau-idm/msal_example. Its FIDO handler is
// compiled from the pinned example and runs against the local authenticator.
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use himmelblau::{
    discovery::Services, error::MsalError, AuthOption, BrokerClientApplication, EnrollAttrs,
    PrimaryRefreshToken, UserToken,
};
use kanidm_hsm_crypto::{
    provider::{BoxedDynTpm, SoftTpm, Tpm},
    AuthValue,
};
use openssl::x509::X509;
use pyo3::{
    exceptions::{PyRuntimeError, PyValueError},
    prelude::*,
    types::PyBytes,
};
use serde_json::json;
use std::time::Duration;
use tokio::runtime::Runtime;
use zeroize::Zeroizing;

fn err(e: impl std::fmt::Display) -> PyErr {
    PyRuntimeError::new_err(e.to_string())
}
fn protocol_error(e: MsalError) -> PyErr {
    match e {
        MsalError::GeneralFailure(s) => err(s),
        other => err(other),
    }
}

async fn login(app: &BrokerClientApplication, username: &str) -> PyResult<UserToken> {
    let options = [AuthOption::Fido, AuthOption::Passwordless];
    let init = app
        .check_user_exists(username, &options)
        .await
        .map_err(protocol_error)?;
    let password = if init.passwordless() {
        None
    } else {
        Some(Zeroizing::new(
            rpassword::prompt_password("Entra password: ").map_err(err)?,
        ))
    };
    let mut flow = app
        .initiate_acquire_token_by_mfa_flow_for_device_enrollment(
            username,
            password.as_ref().map(|s| s.as_str()),
            &options,
            Some(init),
        )
        .await
        .map_err(protocol_error)?;
    eprintln!("{}", flow.msg);
    let response = match flow.mfa_method().as_str() {
        "FidoKey" => Some(msal_example::fido_auth(&flow).await.map_err(err)?),
        "AccessPass" | "PhoneAppOTP" | "OneWaySMS" | "ConsolidatedTelephony" | "EmailOTP" => {
            Some(rpassword::prompt_password("Authentication code: ").map_err(err)?)
        }
        _ => None,
    };
    if let Some(value) = response {
        return app
            .acquire_token_by_mfa_flow(username, Some(&value), None, &mut flow)
            .await
            .map_err(protocol_error);
    }
    for attempt in 1..=flow.max_poll_attempts.unwrap_or(120) {
        match app
            .acquire_token_by_mfa_flow(username, None, Some(attempt), &mut flow)
            .await
        {
            Err(MsalError::MFAPollContinue) => {
                tokio::time::sleep(Duration::from_millis(
                    flow.polling_interval.unwrap_or(5000).into(),
                ))
                .await
            }
            other => return other.map_err(protocol_error),
        }
    }
    Err(err("MFA polling expired"))
}

#[pyclass(unsendable)]
struct Session {
    rt: Runtime,
    app: BrokerClientApplication,
    token: UserToken,
    drs: Services,
    domain: String,
}

#[pymethods]
impl Session {
    #[new]
    fn new(tenant: &str, username: &str) -> PyResult<Self> {
        let domain = username
            .rsplit_once('@')
            .ok_or_else(|| PyValueError::new_err("expected a UPN"))?
            .1
            .to_owned();
        let rt = Runtime::new().map_err(err)?;
        let app = BrokerClientApplication::new(
            Some(&format!("https://login.microsoftonline.com/{tenant}")),
            None,
            None,
            None,
            Duration::from_secs(30),
        )
        .map_err(protocol_error)?;
        let initial = rt.block_on(login(&app, username))?;
        let token = rt
            .block_on(
                app.acquire_token_by_refresh_token_for_device_enrollment(&initial.refresh_token),
            )
            .map_err(protocol_error)?;
        if !token
            .tenant_id()
            .map_err(protocol_error)?
            .eq_ignore_ascii_case(tenant)
        {
            return Err(err(
                "authenticated tenant differs from the requested tenant",
            ));
        }
        let access = token
            .access_token
            .as_deref()
            .ok_or_else(|| err("no DRS access token"))?;
        let drs = rt
            .block_on(app.discover_services(access, &domain))
            .map_err(protocol_error)?;
        Ok(Self {
            rt,
            app,
            token,
            drs,
            domain,
        })
    }

    fn join(&self, name: String, csr: &[u8], transport: &[u8]) -> PyResult<(Vec<u8>, String)> {
        let attrs = EnrollAttrs::new(self.domain.clone(), Some(name), None, Some(8), None)
            .map_err(protocol_error)?;
        let access = self
            .token
            .access_token
            .as_deref()
            .ok_or_else(|| err("no DRS access token"))?;
        let (cert, id) = self
            .rt
            .block_on(self.drs.probe_join(access, attrs, transport, csr))
            .map_err(protocol_error)?;
        Ok((cert.to_der().map_err(err)?, id))
    }

    fn issue(&self, py: Python<'_>, cert: &[u8], alg: &str, sign: Py<PyAny>) -> PyResult<Prt> {
        let cert_obj = X509::from_der(cert).map_err(err)?;
        let jwt = self
            .rt
            .block_on(
                self.app
                    .build_jwt_by_refresh_token(&self.token.refresh_token, Some(&cert_obj)),
            )
            .map_err(protocol_error)?;
        let mut header = serde_json::to_value(jwt.header()).map_err(err)?;
        let spki = cert_obj
            .public_key()
            .and_then(|key| key.public_key_to_der())
            .map_err(err)?;
        header["kid"] = json!(openssl::sha::sha256(&spki)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>());
        header["alg"] = json!(alg);
        header["x5c"] = json!([STANDARD.encode(cert)]);
        let input = Zeroizing::new(format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.to_string()),
            URL_SAFE_NO_PAD.encode(jwt.payload())
        ));
        let sig: Vec<u8> = sign
            .call1(py, (PyBytes::new(py, input.as_bytes()),))?
            .extract(py)?;
        let signed = Zeroizing::new(format!(
            "{}.{}",
            input.as_str(),
            URL_SAFE_NO_PAD.encode(sig)
        ));
        Ok(Prt {
            inner: self
                .rt
                .block_on(self.app.acquire_user_prt_jwt(&signed))
                .map_err(protocol_error)?,
        })
    }

    fn exchange(
        &self,
        prt: &Prt,
        session_key: &[u8],
        observe_header: Py<PyAny>,
        py: Python<'_>,
    ) -> PyResult<()> {
        if session_key.len() != 32 {
            return Err(err("expected a 256-bit PRT session key"));
        }
        let mut tpm = BoxedDynTpm::new(SoftTpm::new());
        let auth = AuthValue::ephemeral().map_err(|_| err("TPM entropy"))?;
        let root = tpm
            .root_storage_key_create(&auth)
            .map_err(|_| err("TPM create"))?;
        let storage = tpm
            .root_storage_key_load(&auth, &root)
            .map_err(|_| err("TPM load"))?;
        let mut header = None;
        let result = self.rt.block_on(self.app.probe_exchange_v3(
            &prt.inner,
            vec!["https://graph.microsoft.com/User.Read"],
            &mut tpm,
            &storage,
            |_, ctx| {
                crypto_glue::nist_sp800_108_kdf_hmac_sha256::derive_key_aes256(
                    session_key,
                    b"AzureAD-SecureConversation",
                    ctx,
                )
                .ok_or_else(|| MsalError::CryptoFail("KDF".into()))
            },
            |body| {
                if !body.trim_start().starts_with('{') {
                    header = body.split_once('.').map(|(h, _)| h.to_owned());
                }
            },
        ));
        // Report a new server-selected algorithm even if compact-jwt cannot decode it.
        if let Some(h) = header {
            observe_header.call1(py, (h,))?;
        }
        let token = result.map_err(protocol_error)?;
        if token.access_token.as_deref().unwrap_or_default().is_empty() {
            return Err(err("exchange returned no access token"));
        }
        Ok(())
    }
}

#[pyclass(unsendable)]
struct Prt {
    inner: PrimaryRefreshToken,
}
#[pymethods]
impl Prt {
    #[getter]
    fn envelope(&self) -> Option<&str> {
        self.inner.probe_session_envelope()
    }
}

#[pymodule]
fn _probe_native(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<Session>()?;
    m.add_class::<Prt>()
}
