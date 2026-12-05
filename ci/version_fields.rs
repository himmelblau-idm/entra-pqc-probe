//! Record only the version selectors received by the disposable CI fixture.
use anyhow::Result;
use mittelblau::server::Request;
use serde_json::{Value, json};
use std::{fs::OpenOptions, io::Write, path::Path};
use url::Url;

fn claim(jwt: &str, key: &str) -> Option<String> {
    let mut part = jwt.split('.').nth(1)?.replace('-', "+").replace('_', "/");
    while !part.len().is_multiple_of(4) {
        part.push('=');
    }
    let bytes = openssl::base64::decode_block(&part).ok()?;
    serde_json::from_slice::<Value>(&bytes)
        .ok()?
        .get(key)?
        .as_str()
        .map(str::to_owned)
}

pub fn record(dir: &Path, req: &Request) -> Result<()> {
    let url = Url::parse("https://fixture/")?.join(&req.target)?;
    let mut fields = serde_json::Map::new();
    for (name, value) in url
        .query_pairs()
        .chain(url::form_urlencoded::parse(&req.body))
    {
        match &*name {
            "api-version" | "prt_protocol_version" | "windows_api_version" => {
                fields.insert(name.into_owned(), json!(value));
            }
            "signedRequest" => {
                if let Some(v) = claim(&value, "version") {
                    fields.insert("signed.version".into(), json!(v));
                }
            }
            _ => {}
        }
    }
    for name in ["x-ms-devicecredential", "x-ms-refreshtokencredential"] {
        if let Some(v) = req
            .headers
            .get(name)
            .and_then(|jwt| claim(jwt, "windows_api_version"))
        {
            fields.insert(name.to_owned(), json!(v));
        }
    }
    if !fields.is_empty() {
        let mut out = OpenOptions::new()
            .append(true)
            .create(true)
            .open(dir.join("versions.jsonl"))?;
        writeln!(out, "{}", json!({"path":url.path(),"fields":fields}))?;
    }
    Ok(())
}
