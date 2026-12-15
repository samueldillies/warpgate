use std::sync::LazyLock;
use std::time::Duration;

use aws_config::sts::AssumeRoleProvider;
use aws_credential_types::Credentials;
use aws_credential_types::provider::{ProvideCredentials, SharedCredentialsProvider};
use aws_sdk_rds::auth_token::AuthTokenGenerator;
use warpgate_common::DatabaseTargetIamRoleAuth;
use warpgate_common_cache::Cache;
use warpgate_tls::TlsCryptoLevel;

use crate::AwsError;
use crate::region::parse_rds_region;

/// Session name recorded in the target account's CloudTrail for the assumed role
const ASSUMED_ROLE_SESSION_NAME: &str = "warpgate";

/// (role ARN, external ID, region)
type AssumedRoleKey = (String, Option<String>, String);

/// Assumed-role credentials last an hour by default; reuse them for a fraction
/// of that instead of calling STS on every connection.
static ASSUMED_ROLE_CREDENTIALS: LazyLock<Cache<AssumedRoleKey, (), Credentials>> =
    LazyLock::new(|| Cache::new(Duration::from_mins(15)));

fn non_empty(value: Option<&String>) -> Option<&str> {
    value.map(|v| v.trim()).filter(|v| !v.is_empty())
}

/// Boxed like `load_config`: the STS provider future would otherwise be
/// inlined into the database connection futures.
async fn assumed_role_credentials(
    key: &AssumedRoleKey,
    config: &aws_config::SdkConfig,
) -> Result<Credentials, AwsError> {
    ASSUMED_ROLE_CREDENTIALS
        .get_or_build(key, &(), || async {
            let (role_arn, external_id, _) = key;
            let mut builder = AssumeRoleProvider::builder(role_arn)
                .session_name(ASSUMED_ROLE_SESSION_NAME)
                .configure(config);
            if let Some(external_id) = external_id {
                builder = builder.external_id(external_id);
            }
            builder
                .build()
                .await
                .provide_credentials()
                .await
                .map_err(AwsError::from)
        })
        .await
}

/// Generate an RDS IAM authentication token.
///
/// This token is a presigned URL that can be used as a password to connect
/// to an RDS instance using IAM authentication. It is signed with Warpgate's
/// own credentials, or with those of `auth.role_arn` when set.
pub async fn generate_rds_auth_token(
    host: &str,
    port: u16,
    username: &str,
    auth: &DatabaseTargetIamRoleAuth,
    crypto_level: TlsCryptoLevel,
) -> Result<String, AwsError> {
    let region_name = match non_empty(auth.region.as_ref()) {
        Some(region) => region.to_owned(),
        None => parse_rds_region(host).ok_or_else(|| AwsError::RegionUnknown(host.into()))?,
    };

    let region = aws_sdk_sts::config::Region::new(region_name.clone());
    let mut config = crate::load_config(
        aws_config::defaults(aws_config::BehaviorVersion::latest()).region(region),
        crypto_level,
    )
    .await;

    if let Some(role_arn) = non_empty(auth.role_arn.as_ref()) {
        let external_id = non_empty(auth.external_id.as_ref()).map(str::to_owned);
        let key = (role_arn.to_owned(), external_id, region_name);
        let credentials = Box::pin(assumed_role_credentials(&key, &config)).await?;
        config = config
            .into_builder()
            .credentials_provider(SharedCredentialsProvider::new(credentials))
            .build();
    }

    let generator = AuthTokenGenerator::new(
        aws_sdk_rds::auth_token::Config::builder()
            .hostname(host)
            .port(u64::from(port))
            .username(username)
            .build()
            .map_err(AwsError::from)?,
    );
    let token = generator
        .auth_token(&config)
        .await
        .map_err(AwsError::from)?;

    Ok(token.to_string())
}
