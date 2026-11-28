use reqwest::blocking::Client;
use reqwest::{Certificate, Proxy, StatusCode};
use std::{env, fs, time::Duration};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let ca = fs::read(env::var("GLITCHDECK_CA_CERT")?)?;
    let client = Client::builder()
        .proxy(Proxy::https(env::var("HTTPS_PROXY")?)?)
        .add_root_certificate(Certificate::from_pem(&ca)?)
        .timeout(Duration::from_secs(10))
        .build()?;
    let response = client
        .get(format!("{}/plain", env::var("GLITCHDECK_TARGET")?))
        .send()?;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.text()?, "smoke\n");
    Ok(())
}
