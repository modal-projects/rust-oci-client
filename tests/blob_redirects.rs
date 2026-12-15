use anyhow::{Context, Result};
use futures_util::future::try_join_all;
use futures_util::TryStreamExt;
use oci_client::client::{BlobResponse, ClientConfig, ClientProtocol};
use oci_client::errors::OciDistributionError;
use oci_client::manifest::OciDescriptor;
use oci_client::secrets::RegistryAuth;
use oci_client::{Client, Reference, RegistryOperation};
use wiremock::matchers::{header_exists, method, path};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

struct Pull {
    client: Client,
    image: Reference,
    layer: OciDescriptor,
}

impl Pull {
    async fn new(registry: &MockServer) -> Result<Self> {
        Self::with_config(
            registry,
            ClientConfig {
                cache_blob_redirects: true,
                ..Default::default()
            },
        )
        .await
    }

    async fn with_config(registry: &MockServer, config: ClientConfig) -> Result<Self> {
        Mock::given(path("/v2/"))
            .respond_with(
                ResponseTemplate::new(401)
                    .insert_header("www-authenticate", "Basic realm=\"test\""),
            )
            .mount(registry)
            .await;
        let client = Client::try_from(ClientConfig {
            protocol: ClientProtocol::Http,
            ..config
        })?;
        let image = format!("{}/org/image:latest", registry.address()).parse()?;
        let auth = RegistryAuth::Basic("test".into(), "password".into());
        client.auth(&image, &auth, RegistryOperation::Pull).await?;
        let layer = OciDescriptor {
            digest: format!("sha256:{}", "a".repeat(64)),
            size: 256,
            ..Default::default()
        };
        Ok(Self {
            client,
            image,
            layer,
        })
    }

    async fn read(&self, offset: u64, length: u64) -> Result<BlobResponse> {
        Ok(self
            .client
            .pull_blob_stream_partial(&self.image, &self.layer, offset, Some(length))
            .await?)
    }
}

fn redirect_to(target: String) -> Mock {
    Mock::given(method("GET"))
        .and(header_exists("authorization"))
        .respond_with(ResponseTemplate::new(307).insert_header("location", target))
}

async fn check_range(layer: &Pull, offset: u64) -> Result<()> {
    let BlobResponse::Partial(stream) = layer.read(offset, 4).await? else {
        anyhow::bail!("expected a partial response");
    };
    let out = stream.stream.map_ok(|b| b.to_vec()).try_concat().await?;
    assert_eq!(
        out,
        (offset..offset + 4).map(|b| b as u8).collect::<Vec<_>>()
    );
    Ok(())
}

fn serve_ranges() -> Mock {
    Mock::given(path("/layer")).respond_with(range_response)
}

fn range_response(request: &Request) -> ResponseTemplate {
    let range = request.headers["range"]
        .to_str()
        .unwrap()
        .strip_prefix("bytes=")
        .unwrap();
    let (start, end) = range.split_once('-').unwrap();
    let bytes = (start.parse::<u8>().unwrap()..=end.parse::<u8>().unwrap()).collect::<Vec<_>>();
    ResponseTemplate::new(206)
        .insert_header("connection", "close")
        .insert_header("content-range", format!("bytes {range}/256"))
        .set_body_bytes(bytes)
}

#[tokio::test]
async fn reuse_footer_redirect_for_index_and_concurrent_ranges() -> Result<()> {
    let registry = MockServer::start().await;
    let storage = MockServer::start().await;
    redirect_to(format!("{}/layer?signature=secret", storage.uri()))
        .expect(1)
        .mount(&registry)
        .await;
    serve_ranges().expect(64).mount(&storage).await;
    let pull = Pull::new(&registry).await?;
    // Read the footer and index before requesting the file ranges in parallel.
    check_range(&pull, 252).await?;
    check_range(&pull, 248).await?;
    try_join_all((0..62).map(|i| check_range(&pull, i * 4))).await?;
    // One authentication challenge and one blob request.
    assert_eq!(registry.received_requests().await.unwrap().len(), 2);
    for request in storage.received_requests().await.unwrap() {
        assert_eq!(request.url.query(), Some("signature=secret"));
        assert!(!request.headers.contains_key("authorization"));
    }
    Ok(())
}

#[tokio::test]
async fn reject_wrong_range_without_exposing_url() -> Result<()> {
    let registry = MockServer::start().await;
    let storage = MockServer::start().await;
    redirect_to(format!("{}/layer?signature=secret", storage.uri()))
        .mount(&registry)
        .await;
    Mock::given(path("/layer"))
        .respond_with(
            ResponseTemplate::new(206)
                .insert_header("connection", "close")
                .insert_header("content-range", "bytes 0-3/256"),
        )
        .mount(&storage)
        .await;
    let result = Pull::new(&registry).await?.read(4, 4).await;
    let error = result.err().context("accepted the wrong range")?;
    assert!(format!("{error:?}").contains("content range"));
    assert!(!format!("{error:?}").contains("secret"));
    Ok(())
}

#[tokio::test]
async fn read_directly_when_registry_serves_ranges() -> Result<()> {
    let registry = MockServer::start().await;
    Mock::given(header_exists("authorization"))
        .respond_with(range_response)
        .expect(64)
        .mount(&registry)
        .await;
    let pull = Pull::new(&registry).await?;
    try_join_all((0..64).map(|i| check_range(&pull, i * 4))).await?;
    Ok(())
}

#[tokio::test]
async fn signed_urls_are_private_to_one_pull() -> Result<()> {
    let registry = MockServer::start().await;
    let storage = MockServer::start().await;
    redirect_to(format!("{}/layer", storage.uri()))
        .expect(2)
        .mount(&registry)
        .await;
    serve_ranges().expect(4).mount(&storage).await;
    for _ in 0..2 {
        let pull = Pull::new(&registry).await?;
        pull.read(0, 4).await?;
        pull.read(16, 4).await?;
    }
    Ok(())
}

#[tokio::test]
async fn reuse_is_opt_in() -> Result<()> {
    let registry = MockServer::start().await;
    let storage = MockServer::start().await;
    redirect_to(format!("{}/layer", storage.uri()))
        .expect(2)
        .mount(&registry)
        .await;
    serve_ranges().expect(2).mount(&storage).await;
    let pull = Pull::with_config(&registry, ClientConfig::default()).await?;
    pull.read(0, 4).await?;
    pull.read(4, 4).await?;
    Ok(())
}

#[tokio::test]
async fn check_manifest_size_on_cached_range() -> Result<()> {
    let registry = MockServer::start().await;
    let storage = MockServer::start().await;
    redirect_to(format!("{}/layer", storage.uri()))
        .expect(1)
        .mount(&registry)
        .await;
    serve_ranges().expect(2).mount(&storage).await;
    let mut pull = Pull::new(&registry).await?;
    pull.read(0, 4).await?;
    pull.layer.size = 257;
    let error = pull
        .read(4, 4)
        .await
        .err()
        .context("wrong total accepted")?;
    assert!(matches!(
        error.downcast_ref::<OciDistributionError>(),
        Some(OciDistributionError::SpecViolationError(_))
    ));
    Ok(())
}

#[tokio::test]
async fn cached_storage_denial_is_redacted_without_retrying_the_registry() -> Result<()> {
    let registry = MockServer::start().await;
    let storage = MockServer::start().await;
    redirect_to(format!("{}/layer?signature=secret", storage.uri()))
        .expect(1)
        .mount(&registry)
        .await;
    serve_ranges()
        .up_to_n_times(1)
        .expect(1)
        .mount(&storage)
        .await;
    Mock::given(path("/layer"))
        .respond_with(ResponseTemplate::new(403).set_body_string("signature=secret"))
        .expect(1)
        .mount(&storage)
        .await;
    let pull = Pull::new(&registry).await?;
    check_range(&pull, 252).await?;
    let error = pull.read(4, 4).await.err().context("expected denial")?;
    assert!(matches!(
        error.downcast_ref::<OciDistributionError>(),
        Some(OciDistributionError::ServerError { code: 403, .. })
    ));
    assert!(!format!("{error:?}").contains("secret"));
    Ok(())
}

#[tokio::test]
async fn same_digest_in_another_repository_needs_its_own_redirect() -> Result<()> {
    let registry = MockServer::start().await;
    let storage = MockServer::start().await;
    redirect_to(format!("{}/layer", storage.uri()))
        .expect(2)
        .mount(&registry)
        .await;
    serve_ranges().expect(4).mount(&storage).await;
    let mut pull = Pull::new(&registry).await?;
    pull.read(0, 4).await?;
    pull.read(4, 4).await?;
    pull.image = format!("{}/org/other:latest", registry.address()).parse()?;
    pull.read(0, 4).await?;
    pull.read(4, 4).await?;
    Ok(())
}

#[tokio::test]
async fn failed_storage_request_does_not_populate_the_cache() -> Result<()> {
    let registry = MockServer::start().await;
    let storage = MockServer::start().await;
    redirect_to(format!("{}/layer?signature=secret", storage.uri()))
        .expect(2)
        .mount(&registry)
        .await;
    Mock::given(path("/layer"))
        .respond_with(ResponseTemplate::new(429).insert_header("retry-after", "60"))
        .up_to_n_times(1)
        .expect(1)
        .mount(&storage)
        .await;
    serve_ranges().expect(1).mount(&storage).await;
    let pull = Pull::new(&registry).await?;
    let error = pull.read(0, 4).await.err().context("expected throttling")?;
    assert!(matches!(
        error.downcast_ref::<OciDistributionError>(),
        Some(OciDistributionError::ServerError { code: 429, .. })
    ));
    assert!(!format!("{error:?}").contains("secret"));
    check_range(&pull, 0).await
}

#[tokio::test]
async fn require_content_range_only_for_redirected_reads() -> Result<()> {
    for redirect in [false, true] {
        let registry = MockServer::start().await;
        let storage = MockServer::start().await;
        let target = if redirect {
            redirect_to(format!("{}/layer", storage.uri()))
                .mount(&registry)
                .await;
            &storage
        } else {
            &registry
        };
        Mock::given(header_exists("range"))
            .respond_with(ResponseTemplate::new(206).set_body_bytes(vec![1; 4]))
            .expect(1)
            .mount(target)
            .await;
        let result = Pull::new(&registry).await?.read(0, 4).await;
        if redirect {
            let error = result.err().context("missing Content-Range accepted")?;
            assert!(matches!(
                error.downcast_ref::<OciDistributionError>(),
                Some(OciDistributionError::SpecViolationError(_))
            ));
        } else {
            assert!(matches!(result?, BlobResponse::Partial(_)));
        }
    }
    Ok(())
}

#[tokio::test]
async fn range_unit_is_case_insensitive() -> Result<()> {
    let registry = MockServer::start().await;
    let storage = MockServer::start().await;
    redirect_to(format!("{}/layer", storage.uri()))
        .expect(1)
        .mount(&registry)
        .await;
    Mock::given(path("/layer"))
        .respond_with(
            ResponseTemplate::new(206)
                .insert_header("content-range", "Bytes 0-3/256")
                .set_body_bytes(vec![0, 1, 2, 3]),
        )
        .expect(2)
        .mount(&storage)
        .await;
    let pull = Pull::new(&registry).await?;
    check_range(&pull, 0).await?;
    check_range(&pull, 0).await
}

#[tokio::test]
async fn inconsistent_lengths_are_rejected_before_and_after_caching() -> Result<()> {
    let registry = MockServer::start().await;
    let storage = MockServer::start().await;
    redirect_to(format!("{}/layer", storage.uri()))
        .expect(2)
        .mount(&registry)
        .await;
    for len in [3, 4, 5] {
        Mock::given(path("/layer"))
            .respond_with(
                ResponseTemplate::new(206)
                    .insert_header("content-range", "bytes 0-3/256")
                    .set_body_bytes((0..len).collect::<Vec<u8>>()),
            )
            .up_to_n_times(1)
            .expect(1)
            .mount(&storage)
            .await;
    }
    let pull = Pull::new(&registry).await?;
    for len in [3, 4, 5] {
        if len == 4 {
            check_range(&pull, 0).await?;
        } else {
            let error = pull
                .read(0, 4)
                .await
                .err()
                .context("accepted wrong length")?;
            assert!(matches!(
                error.downcast_ref::<OciDistributionError>(),
                Some(OciDistributionError::SpecViolationError(_))
            ));
        }
    }
    Ok(())
}
