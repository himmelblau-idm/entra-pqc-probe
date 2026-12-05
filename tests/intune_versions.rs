//! Check the selectors as received by an HTTP server. The pinned Mittelblau
//! fixture does not implement these Intune endpoints.
use himmelblau::{
    graph::IntuneServiceEndpoints,
    intune::{IntuneForLinux, IntuneStatus},
    probe_versions::{measure, Field},
    EnrollAttrs, UserToken,
};
use kanidm_hsm_crypto::{
    provider::{BoxedDynTpm, SoftTpm, Tpm},
    AuthValue,
};
use serde_json::json;
use std::{
    io::{BufRead, BufReader, Write},
    net::TcpListener,
    thread,
    time::Duration,
};

#[test]
fn intune_versions_on_wire() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let endpoints: IntuneServiceEndpoints = serde_json::from_value(json!({"value": [
        {"providerName":"LinuxEnrollmentService", "uri": base}, {"providerName":"LinuxDeviceCheckinService", "uri":base},
        {"providerName":"IWService", "uri":base}]})).unwrap();
    let token: UserToken = serde_json::from_value(json!({"token_type":"Bearer","expires_in":300,
        "ext_expires_in":300,"access_token":"fixture","refresh_token":"fixture"}))
    .unwrap();
    let attrs =
        EnrollAttrs::new("example.test".into(), Some("test".into()), None, None, None).unwrap();
    let mut tpm = BoxedDynTpm::new(SoftTpm::new());
    let auth = AuthValue::ephemeral().unwrap();
    let root = tpm.root_storage_key_create(&auth).unwrap();
    let storage = tpm.root_storage_key_load(&auth, &root).unwrap();
    let checks = [
        ("POST", "/enroll", "1.0"),
        ("POST", "/details", "1.0"),
        ("POST", "/status", "1.0"),
        ("GET", "/policies/device", "1.0"),
        ("GET", "/Devices(guid'device')", "16.4"),
    ];
    let observer = thread::spawn(move || {
        for (method, path, baseline) in checks {
            let versions = if baseline == "1.0" {
                ["1.1", "1.2", "2.0", "1.0"]
            } else {
                ["16.5", "16.6", "17.0", "16.4"]
            };
            for version in versions {
                let (mut socket, _) = listener.accept().unwrap();
                let mut input = BufReader::new(&socket);
                let mut line = String::new();
                input.read_line(&mut line).unwrap();
                let target = line.split_whitespace().nth(1).unwrap();
                assert!(line.starts_with(&format!("{method} {path}?")), "{line}");
                assert_eq!(
                    target
                        .split('?')
                        .nth(1)
                        .unwrap()
                        .split('&')
                        .filter_map(|s| s.strip_prefix("api-version="))
                        .collect::<Vec<_>>(),
                    [version]
                );
                let mut length = 0;
                loop {
                    line.clear();
                    input.read_line(&mut line).unwrap();
                    if line == "\r\n" {
                        break;
                    }
                    if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        length = v.trim().parse().unwrap();
                    }
                }
                std::io::Read::read_exact(&mut input, &mut vec![0; length]).unwrap();
                write!(socket, "HTTP/1.1 400 Bad Request\r\nContent-Length: 8\r\nConnection: close\r\n\r\nrejected").unwrap();
            }
        }
    });
    rt.block_on(async {
        let client = IntuneForLinux::new(endpoints, Duration::from_secs(5)).unwrap();
        for (_, path, baseline) in checks {
            let versions = if baseline == "1.0" {
                ["1.1", "1.2", "2.0"]
            } else {
                ["16.5", "16.6", "17.0"]
            };
            for version in versions.into_iter().map(Some).chain([None]) {
                let operation = async {
                    match path {
                        "/enroll" => client
                            .enroll(&token, &attrs, "", &mut tpm, &storage)
                            .await
                            .map(|_| ()),
                        "/details" => client.details(&token, &attrs, "device").await,
                        "/status" => client
                            .status(
                                &token,
                                IntuneStatus {
                                    device_id: Some("device".into()),
                                    policy_statuses: vec![],
                                },
                            )
                            .await
                            .map(|_| ()),
                        "/policies/device" => client.policies(&token, "device").await.map(|_| ()),
                        _ => client
                            .get_compliance_info(&token, "device")
                            .await
                            .map(|_| ()),
                    }
                };
                let result = match version {
                    Some(v) => measure(Field::ApiVersion, v, operation).await,
                    None => operation.await,
                };
                let message = result.unwrap_err().to_string();
                assert!(
                    message.contains("400") && message.contains("rejected"),
                    "{message}"
                );
            }
        }
    });
    observer.join().unwrap();
}
