use super::{err, protocol_error, Session};
use himmelblau::{
    probe_versions::{measure, Field},
    BrokerClientApplication, EnrollAttrs,
};
use kanidm_hsm_crypto::{
    provider::BoxedDynTpm,
    structures::{SealedData, StorageKey},
};
use pyo3::prelude::*;
use std::time::Duration;
use tokio::runtime::Runtime;

#[pyclass(unsendable)]
pub(super) struct Legacy {
    rt: Runtime,
    app: BrokerClientApplication,
    linux: BrokerClientApplication,
    tpm: BoxedDynTpm,
    storage: StorageKey,
    prt: Option<SealedData>,
    tenant: String,
    name: String,
    #[pyo3(get)]
    device_id: String,
}

impl Legacy {
    pub(super) fn new(session: &Session, name: String) -> PyResult<Self> {
        let tenant = session.token.tenant_id().map_err(protocol_error)?;
        let mut app = BrokerClientApplication::new(
            Some(&format!("https://login.microsoftonline.com/{tenant}")),
            None,
            None,
            None,
            Duration::from_secs(30),
        )
        .map_err(protocol_error)?;
        let attrs = EnrollAttrs::new(
            session.domain.clone(),
            Some(name.clone()),
            None,
            Some(8),
            None,
        )
        .map_err(protocol_error)?;
        let (mut tpm, storage) = super::soft_storage()?;
        let (transport, cert, device_id) = session
            .rt
            .block_on(app.enroll_device(&session.token.refresh_token, attrs, &mut tpm, &storage))
            .map_err(protocol_error)?;
        let linux = BrokerClientApplication::new(
            Some(&format!("https://login.microsoftonline.com/{tenant}")),
            Some(himmelblau::LINUX_BROKER_APP_ID),
            Some(transport),
            Some(cert),
            Duration::from_secs(30),
        )
        .map_err(protocol_error)?;
        Ok(Self {
            rt: Runtime::new().map_err(err)?,
            app,
            linux,
            tpm,
            storage,
            prt: None,
            tenant,
            name,
            device_id,
        })
    }
    pub(super) fn linux_token(&mut self, scope: &str) -> PyResult<himmelblau::UserToken> {
        let prt = self
            .prt
            .as_ref()
            .ok_or_else(|| err("missing control PRT"))?;
        self.rt
            .block_on(self.linux.exchange_prt_for_access_token(
                prt,
                vec![scope],
                None,
                &mut self.tpm,
                &self.storage,
            ))
            .map_err(protocol_error)
    }
}

#[pymethods]
impl Legacy {
    fn intune_graph_token(&mut self) -> PyResult<String> {
        self.linux_token("00000003-0000-0000-c000-000000000000/.default")?
            .access_token
            .take()
            .ok_or_else(|| err("no Graph token for Intune endpoint discovery"))
    }

    fn intune(&mut self, domain: String, endpoints_json: &str) -> PyResult<super::intune::Intune> {
        super::intune::Intune::new(
            self,
            domain,
            serde_json::from_str(endpoints_json).map_err(err)?,
        )
    }

    fn bootstrap(&mut self, session: &Session) -> PyResult<()> {
        self.prt = Some(
            self.rt
                .block_on(self.app.acquire_user_prt_by_refresh_token(
                    &session.token.refresh_token,
                    &mut self.tpm,
                    &self.storage,
                ))
                .map_err(protocol_error)?,
        );
        Ok(())
    }

    fn check(&mut self, site: &str, version: &str, username: &str) -> PyResult<()> {
        let field = match site {
            "legacy-authorize-path" => Field::AuthorizePath,
            "legacy-sso-refresh" => Field::RefreshCredential,
            "legacy-sso-device" => Field::DeviceCredential,
            "legacy-sid-payload" => Field::SidPayload,
            _ => Field::WindowsApi,
        };
        self.rt
            .block_on(measure(field, version, async {
                let tpm = &mut self.tpm;
                let storage = &self.storage;
                match site {
                    "legacy-p2p-device" => self
                        .app
                        .acquire_device_p2p_certificate(
                            &self.tenant,
                            &self.name,
                            None,
                            tpm,
                            storage,
                        )
                        .await
                        .map(|_| ()),
                    "legacy-sid-windows" | "legacy-sid-payload" => self
                        .app
                        .resolve_nametosid(username, tpm, storage)
                        .await
                        .map(|_| ()),
                    _ => {
                        let prt = self.prt.as_ref().ok_or_else(|| {
                            himmelblau::error::MsalError::Missing("control PRT".into())
                        })?;
                        match site {
                            "legacy-p2p-user" => self
                                .app
                                .acquire_user_p2p_certificate(prt, tpm, storage)
                                .await
                                .map(|_| ()),
                            "legacy-renew" => self
                                .app
                                .exchange_prt_for_prt(prt, tpm, storage, false)
                                .await
                                .map(|_| ()),
                            "legacy-bearer" => {
                                let token = self.app.probe_legacy_bearer(prt, tpm, storage).await?;
                                if token.refresh_token.is_empty() {
                                    return Err(himmelblau::error::MsalError::Missing(
                                        "refresh token".into(),
                                    ));
                                }
                                Ok(())
                            }
                            "legacy-sso-device"
                            | "legacy-sso-refresh"
                            | "legacy-authorize-path" => {
                                let token = self
                                    .app
                                    .exchange_prt_for_access_token(
                                        prt,
                                        vec![],
                                        Some("https://graph.microsoft.com".into()),
                                        tpm,
                                        storage,
                                    )
                                    .await?;
                                if token.access_token.as_deref().unwrap_or_default().is_empty() {
                                    return Err(himmelblau::error::MsalError::Missing(
                                        "access token".into(),
                                    ));
                                }
                                Ok(())
                            }
                            _ => Err(himmelblau::error::MsalError::ConfigError(
                                "unknown broker operation".into(),
                            )),
                        }
                    }
                }
            }))
            .map_err(protocol_error)
    }
}
