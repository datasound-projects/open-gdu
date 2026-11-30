//! Optional read-only model observations from the fixed local Ollama endpoint.
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use std::{collections::HashSet, time::Duration};

const LIMIT: usize = 512 * 1024;
const MAX_MODELS: usize = 2048;
const LOCAL: &str = "http://127.0.0.1:11434";

#[derive(Default, Deserialize)]
#[serde(default)]
pub struct Details {
    pub family: String,
    pub format: String,
    pub parameter_size: String,
    pub quantization_level: String,
}

#[derive(Default, Deserialize)]
#[serde(default)]
pub struct Model {
    pub name: String,
    digest: String,
    pub size: u64,
    pub details: Details,
}

#[derive(Deserialize)]
struct Response {
    models: Vec<Model>,
}

pub struct Usage {
    pub models: Vec<Model>,
    running: Option<HashSet<String>>,
    pub sampled_at: i64,
}

impl Usage {
    pub fn loaded(&self, model: &Model) -> Option<bool> {
        valid_digest(&model.digest).then_some(())?;
        Some(self.running.as_ref()?.contains(&model.digest))
    }
}

fn valid_digest(digest: &str) -> bool {
    digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit())
}

fn parse(json: &[u8]) -> Result<Vec<Model>> {
    ensure!(
        json.len() <= LIMIT,
        "Ollama response exceeds its size limit"
    );
    let Response { mut models } =
        serde_json::from_slice(json).context("Invalid Ollama response")?;
    ensure!(
        models.len() <= MAX_MODELS,
        "Ollama model list exceeds its limit"
    );
    models.retain(|m| {
        !m.name.is_empty() && m.name.len() <= 160 && !m.name.chars().any(char::is_control)
    });
    for m in &mut models {
        for text in [
            &mut m.details.family,
            &mut m.details.format,
            &mut m.details.parameter_size,
            &mut m.details.quantization_level,
        ] {
            if text.len() > 64 || text.chars().any(char::is_control) {
                text.clear();
            }
        }
    }
    Ok(models)
}

async fn request(client: &reqwest::Client, path: &str) -> Result<Vec<Model>> {
    let mut response = client
        .get(format!("{LOCAL}{path}"))
        .send()
        .await?
        .error_for_status()?;
    ensure!(
        response.content_length().is_none_or(|n| n <= LIMIT as u64),
        "Ollama response exceeds its size limit"
    );
    let mut json = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        ensure!(
            json.len() + chunk.len() <= LIMIT,
            "Ollama response exceeds its size limit"
        );
        json.extend_from_slice(&chunk);
    }
    parse(&json)
}

pub fn inspect() -> Result<Usage> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let client = reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(2))
                .build()?;
            let (models, running) =
                tokio::join!(request(&client, "/api/tags"), request(&client, "/api/ps"));
            let mut models = models.context("Could not read the local Ollama model catalog")?;
            models.sort_unstable_by_key(|m| std::cmp::Reverse(m.size));
            let running = running.ok().and_then(|models| {
                models
                    .iter()
                    .all(|m| valid_digest(&m.digest))
                    .then(|| models.into_iter().map(|m| m.digest).collect())
            });
            Ok(Usage {
                models,
                running,
                sampled_at: crate::model::now(),
            })
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metadata_is_bounded_and_loaded_evidence_matches_full_digest() {
        let digest = "a".repeat(64);
        let list = serde_json::json!({"models":[
            {"name":"example:v3","size":32768,"digest":digest,"details":{"family":"fixture","format":"gguf"}},
            {"name":"malformed\nlabel"}
        ]});
        let models = parse(&serde_json::to_vec(&list).unwrap()).unwrap();
        assert_eq!(models.len(), 1);
        let usage = Usage {
            models,
            running: Some(HashSet::from([digest])),
            sampled_at: 1,
        };
        assert_eq!(usage.loaded(&usage.models[0]), Some(true));
        assert_eq!(usage.loaded(&Model::default()), None);
        assert!(parse(&vec![b'a'; LIMIT + 1]).is_err());
    }
}
