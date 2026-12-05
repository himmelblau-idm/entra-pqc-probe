use super::{err, legacy::Legacy, protocol_error};
use himmelblau::{
    graph::IntuneServiceEndpoints,
    intune::{IntuneForLinux, IntuneStatus},
    probe_versions::{measure, Field},
    EnrollAttrs, UserToken,
};
use pyo3::prelude::*;
use std::time::Duration;
use tokio::runtime::Runtime;

#[pyclass(unsendable)]
pub struct Intune {
    rt: Runtime,
    client: IntuneForLinux,
    domain: String,
    enrollment: UserToken,
    compliance: UserToken,
    state: UserToken,
}

impl Intune {
    pub(super) fn new(
        legacy: &mut Legacy,
        domain: String,
        endpoints: IntuneServiceEndpoints,
    ) -> PyResult<Self> {
        let timeout = Duration::from_secs(30);
        Ok(Self {
            rt: Runtime::new().map_err(err)?,
            client: IntuneForLinux::new(endpoints, timeout).map_err(protocol_error)?,
            domain,
            enrollment: legacy.linux_token("d4ebce55-015a-49b5-a083-c84d1797ae8c/.default")?,
            compliance: legacy.linux_token("0000000a-0000-0000-c000-000000000000/.default")?,
            state: legacy.linux_token("b8066b99-6e67-41be-abfa-75db1a2c8809/.default")?,
        })
    }
}

#[pymethods]
impl Intune {
    fn enroll(&self, version: &str, name: String) -> PyResult<String> {
        let attrs = EnrollAttrs::new(self.domain.clone(), Some(name), None, None, None)
            .map_err(protocol_error)?;
        let (mut tpm, storage) = super::soft_storage()?;
        let (_, id) = self
            .rt
            .block_on(measure(
                Field::ApiVersion,
                version,
                self.client
                    .enroll(&self.enrollment, &attrs, "", &mut tpm, &storage),
            ))
            .map_err(protocol_error)?;
        if id.is_empty() {
            return Err(err("empty Intune device ID"));
        }
        Ok(id)
    }

    fn check(&self, operation: &str, version: &str, name: String, id: &str) -> PyResult<()> {
        let attrs = EnrollAttrs::new(self.domain.clone(), Some(name), None, None, None)
            .map_err(protocol_error)?;
        self.rt
            .block_on(measure(Field::ApiVersion, version, async {
                match operation {
                    "details" => self.client.details(&self.compliance, &attrs, id).await,
                    "status" => self
                        .client
                        .status(
                            &self.compliance,
                            IntuneStatus {
                                device_id: Some(id.to_owned()),
                                policy_statuses: vec![],
                            },
                        )
                        .await
                        .map(|_| ()),
                    "policies" => self.client.policies(&self.compliance, id).await.map(|_| ()),
                    "state" => self
                        .client
                        .get_compliance_info(&self.state, id)
                        .await
                        .map(|_| ()),
                    _ => Err(himmelblau::error::MsalError::ConfigError(
                        "unknown Intune operation".into(),
                    )),
                }
            }))
            .map_err(protocol_error)
    }
}
