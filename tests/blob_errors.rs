use anyhow::{Context, Result};
use oci_client::client::{ClientConfig, ClientProtocol};
use oci_client::errors::OciDistributionError;
use oci_client::manifest::OciDescriptor;
use oci_client::{Client, Reference};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn client(registry: &MockServer) -> Result<(Client, Reference, OciDescriptor)> {
    let client = Client::try_from(ClientConfig {
        protocol: ClientProtocol::Http,
        ..Default::default()
    })?;
    let image = format!("{}/org/image:latest", registry.address()).parse()?;
    let layer = OciDescriptor {
        digest: format!("sha256:{}", "a".repeat(64)),
        size: 4,
        ..Default::default()
    };
    Ok((client, image, layer))
}

fn assert_redacted(error: OciDistributionError) {
    assert!(matches!(
        error,
        OciDistributionError::ServerError { code: 403, .. }
    ));
    for message in [error.to_string(), format!("{error:?}")] {
        assert!(!message.contains("url-secret"));
        assert!(!message.contains("body-secret"));
    }
}

#[tokio::test]
async fn redirected_blob_errors_keep_status_without_storage_details() -> Result<()> {
    let registry = MockServer::start().await;
    let storage = MockServer::start().await;
    let (client, image, layer) = client(&registry)?;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(307).insert_header(
            "location",
            format!("{}/blob?signature=url-secret", storage.uri()),
        ))
        .mount(&registry)
        .await;
    Mock::given(path("/blob"))
        .respond_with(ResponseTemplate::new(403).set_body_string("body-secret"))
        .expect(3)
        .mount(&storage)
        .await;

    assert_redacted(
        client
            .pull_blob(&image, &layer, tokio::io::sink())
            .await
            .unwrap_err(),
    );
    assert_redacted(
        client
            .pull_blob_stream(&image, &layer)
            .await
            .err()
            .context("expected failed stream")?,
    );
    assert_redacted(
        client
            .pull_blob_stream_partial(&image, &layer, 0, Some(2))
            .await
            .err()
            .context("expected failed range")?,
    );
    Ok(())
}

#[tokio::test]
async fn alternate_urls_are_tried_before_reporting_a_redacted_error() -> Result<()> {
    let registry = MockServer::start().await;
    let storage = MockServer::start().await;
    let (client, image, mut layer) = client(&registry)?;
    layer.urls = Some(vec![format!(
        "{}/alternate?signature=url-secret",
        storage.uri()
    )]);
    Mock::given(method("GET"))
        .respond_with(
            ResponseTemplate::new(307)
                .insert_header("location", format!("{}/first", storage.uri())),
        )
        .mount(&registry)
        .await;
    Mock::given(path("/first"))
        .respond_with(ResponseTemplate::new(404))
        .expect(1)
        .mount(&storage)
        .await;
    Mock::given(path("/alternate"))
        .respond_with(ResponseTemplate::new(403).set_body_string("body-secret"))
        .expect(1)
        .mount(&storage)
        .await;
    assert_redacted(
        client
            .pull_blob(&image, &layer, tokio::io::sink())
            .await
            .unwrap_err(),
    );
    Ok(())
}

#[tokio::test]
async fn direct_registry_errors_keep_their_diagnostics() -> Result<()> {
    let registry = MockServer::start().await;
    let (client, image, layer) = client(&registry)?;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(429).set_body_string("Rate exceeded"))
        .mount(&registry)
        .await;
    let error = client
        .pull_blob(&image, &layer, tokio::io::sink())
        .await
        .unwrap_err();
    assert!(
        matches!(error, OciDistributionError::ServerError { code: 429, message, .. } if message == "Rate exceeded")
    );
    Ok(())
}

#[tokio::test]
async fn transport_errors_omit_the_redirect_url() -> Result<()> {
    let registry = MockServer::start().await;
    let (client, image, layer) = client(&registry)?;
    Mock::given(method("GET"))
        .respond_with(
            ResponseTemplate::new(307).insert_header("location", "/loop?signature=url-secret"),
        )
        .mount(&registry)
        .await;
    let error = client
        .pull_blob(&image, &layer, tokio::io::sink())
        .await
        .unwrap_err();
    assert!(matches!(error, OciDistributionError::RequestError(_)));
    assert!(!format!("{error:?}").contains("url-secret"));
    Ok(())
}
