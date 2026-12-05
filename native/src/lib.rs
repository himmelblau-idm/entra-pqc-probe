// The login sequence follows himmelblau-idm/msal_example. Its FIDO handler is
// compiled from the pinned example and runs against the local authenticator.
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use himmelblau::probe_versions::{measure, Field};
use himmelblau::{
    discovery::Services, error::MsalError, AuthOption, BrokerClientApplication, EnrollAttrs,
    PrimaryRefreshToken, UserToken,
};
use kanidm_hsm_crypto::{
    provider::{BoxedDynTpm, SoftTpm, Tpm},
    AuthValue,
};
use openssl::{rsa::Rsa, x509::X509};
use std::collections::BTreeMap;
mod intune;
mod legacy;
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
fn soft_storage() -> PyResult<(BoxedDynTpm, kanidm_hsm_crypto::structures::StorageKey)> {
    let mut tpm = BoxedDynTpm::new(SoftTpm::new());
    let auth = AuthValue::ephemeral().map_err(|_| err("TPM entropy"))?;
    let root = tpm
        .root_storage_key_create(&auth)
        .map_err(|_| err("TPM create"))?;
    let storage = tpm
        .root_storage_key_load(&auth, &root)
        .map_err(|_| err("TPM load"))?;
    Ok((tpm, storage))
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

impl Session {
    fn access(&self) -> PyResult<&str> {
        self.token
            .access_token
            .as_deref()
            .ok_or_else(|| err("no DRS access token"))
    }

    fn scoped_token(&self, scope: &str) -> PyResult<UserToken> {
        self.rt
            .block_on(
                self.app
                    .probe_scoped_token(&self.token.refresh_token, scope),
            )
            .map_err(protocol_error)
    }
}

fn advertised(drs: &Services) -> BTreeMap<String, String> {
    let mut versions = BTreeMap::new();
    macro_rules! service {
        ($field:ident, $name:literal) => {
            if let Some(version) = drs.$field.as_ref().and_then(|s| s.service_version.as_ref()) {
                versions.insert($name.to_owned(), version.clone());
            }
        };
    }
    service!(discovery_service, "ServicesService");
    service!(device_registration_service, "DeviceRegistrationService");
    service!(device_join_service, "DeviceJoinService");
    service!(key_provisioning_service, "KeyProvisioningService");
    service!(web_auth_n_service, "WebAuthNService");
    service!(device_management_service, "DeviceManagementService");
    service!(precreate_service, "PrecreateService");
    service!(bpl_service, "BPLService");
    service!(device_join_resource_service, "DeviceJoinResourceService");
    service!(nonce_service, "NonceService");
    versions
}

fn token_field(path: bool, form: Field) -> Field {
    if path {
        Field::OAuthPath
    } else {
        form
    }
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

    fn advertised_versions(&self) -> BTreeMap<String, String> {
        advertised(&self.drs)
    }

    fn discover_version(&self, version: &str) -> PyResult<BTreeMap<String, String>> {
        let drs = self
            .rt
            .block_on(measure(
                Field::ApiVersion,
                version,
                self.app.discover_services(self.access()?, &self.domain),
            ))
            .map_err(protocol_error)?;
        if drs
            .device_join_service
            .as_ref()
            .and_then(|s| s.endpoint.as_deref())
            .is_none()
        {
            return Err(err(
                "discovery response missing DeviceJoinService.JoinEndpoint",
            ));
        }
        Ok(advertised(&drs))
    }

    fn nonce_version(&self, version: &str, oauth: bool) -> PyResult<()> {
        let nonce = if oauth {
            self.rt
                .block_on(measure(Field::OAuthPath, version, self.app.request_nonce()))
        } else {
            self.rt.block_on(measure(
                Field::ApiVersion,
                version,
                self.drs.request_nonce(
                    &self.token.tenant_id().map_err(protocol_error)?,
                    self.access()?,
                ),
            ))
        }
        .map_err(protocol_error)?;
        if nonce.is_empty() {
            return Err(err("empty nonce"));
        }
        Ok(())
    }

    fn hello_version(&self, version: &str, public_der: &[u8]) -> PyResult<()> {
        let key = Rsa::public_key_from_der(public_der).map_err(err)?;
        self.rt
            .block_on(measure(
                Field::ApiVersion,
                version,
                self.drs.provision_key(self.access()?, &key),
            ))
            .map_err(protocol_error)
    }

    fn refresh_version(&self, version: &str) -> PyResult<()> {
        let token = self
            .rt
            .block_on(measure(
                Field::OAuthPath,
                version,
                self.app
                    .acquire_token_by_refresh_token_for_device_enrollment(
                        &self.token.refresh_token,
                    ),
            ))
            .map_err(protocol_error)?;
        if token.access_token.as_deref().unwrap_or_default().is_empty()
            || token.tenant_id().map_err(protocol_error)?
                != self.token.tenant_id().map_err(protocol_error)?
        {
            return Err(err("expected an access token for the authenticated tenant"));
        }
        Ok(())
    }

    fn device_code_version(&self, version: &str) -> PyResult<()> {
        let grant = self
            .rt
            .block_on(measure(
                Field::OAuthPath,
                version,
                self.app.initiate_device_flow_for_device_enrollment(&[]),
            ))
            .map_err(protocol_error)?;
        if grant.device_code.is_empty() || grant.user_code.is_empty() || grant.expires_in == 0 {
            return Err(err("incomplete device grant"));
        }
        Ok(())
    }

    fn graph_token(&self) -> PyResult<String> {
        self.scoped_token("https://graph.microsoft.com/User.Read")?
            .access_token
            .take()
            .ok_or_else(|| err("no Graph access token"))
    }

    fn legacy(&self, name: String) -> PyResult<legacy::Legacy> {
        legacy::Legacy::new(self, name)
    }

    #[pyo3(signature = (name, csr, transport, version=None))]
    fn join(
        &self,
        name: String,
        csr: &[u8],
        transport: &[u8],
        version: Option<&str>,
    ) -> PyResult<(Vec<u8>, String)> {
        let attrs = EnrollAttrs::new(self.domain.clone(), Some(name), None, Some(8), None)
            .map_err(protocol_error)?;
        let access = self
            .token
            .access_token
            .as_deref()
            .ok_or_else(|| err("no DRS access token"))?;
        let request = self.drs.probe_join(access, attrs, transport, csr);
        let (cert, id) = match version {
            Some(v) => self.rt.block_on(measure(Field::ApiVersion, v, request)),
            None => self.rt.block_on(request),
        }
        .map_err(protocol_error)?;
        Ok((cert.to_der().map_err(err)?, id))
    }

    #[pyo3(signature = (cert, alg, sign, version="2.0", path=false))]
    fn issue(
        &self,
        py: Python<'_>,
        cert: &[u8],
        alg: &str,
        sign: Py<PyAny>,
        version: &str,
        path: bool,
    ) -> PyResult<Prt> {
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
                .block_on(measure(
                    token_field(path, Field::WindowsApi),
                    version,
                    self.app.acquire_user_prt_jwt(&signed),
                ))
                .map_err(protocol_error)?,
        })
    }

    #[pyo3(signature = (prt, session_key, observe_header, version="3.0", path=false))]
    fn exchange(
        &self,
        prt: &Prt,
        session_key: &[u8],
        observe_header: Py<PyAny>,
        version: &str,
        path: bool,
        py: Python<'_>,
    ) -> PyResult<()> {
        if session_key.len() != 32 {
            return Err(err("expected a 256-bit PRT session key"));
        }
        let (mut tpm, storage) = soft_storage()?;
        let mut header = None;
        let result = self.rt.block_on(measure(
            token_field(path, Field::PrtProtocol),
            version,
            self.app.probe_exchange_v3(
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
            ),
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
