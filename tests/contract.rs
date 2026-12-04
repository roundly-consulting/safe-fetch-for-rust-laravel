//! The blocked-network contract shared with the PHP and Node twins: every vector, the same
//! verdict.

mod common;

use std::sync::Arc;

use safe_fetch_for_rust_laravel::{FakeDns, SafeFetchApi, SafeFetchManager, networks, urls};
use serde_json::Value;

fn strings(value: &Value) -> Vec<String> {
    let mut list: Vec<String> = value
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item.as_str().unwrap().to_owned())
        .collect();
    list.sort();
    list
}

fn sorted(list: &[&str]) -> Vec<String> {
    let mut list: Vec<String> = list.iter().map(|item| (*item).to_owned()).collect();
    list.sort();
    list
}

#[test]
fn the_table_is_the_contract_table() {
    let contract = common::contract();
    assert_eq!(contract["version"], 1);
    assert_eq!(sorted(&networks::BLOCKED), strings(&contract["blocked_ranges"]));
    let embedding: Vec<(String, usize)> = contract["ipv4_embedding"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| {
            (
                entry["range"].as_str().unwrap().to_owned(),
                usize::try_from(entry["offset"].as_u64().unwrap()).unwrap(),
            )
        })
        .collect();
    let ours: Vec<(String, usize)> = networks::IPV4_EMBEDDING
        .iter()
        .map(|(range, offset)| ((*range).to_owned(), *offset))
        .collect();
    assert_eq!(ours, embedding);
    assert_eq!(
        sorted(&networks::BLOCKED_HOSTNAMES),
        strings(&contract["blocked_hostnames"])
    );
    assert_eq!(
        sorted(&networks::BLOCKED_HOSTNAME_SUFFIXES),
        strings(&contract["blocked_hostname_suffixes"])
    );
}

#[test]
fn every_address_gets_its_verdict() {
    let contract = common::contract();
    let vectors = contract["addresses"].as_array().unwrap();
    assert!(vectors.len() >= 100);
    let wrong: Vec<String> = vectors
        .iter()
        .filter(|vector| {
            networks::is_private(vector["address"].as_str().unwrap()) != vector["blocked"].as_bool().unwrap()
        })
        .map(|vector| vector["address"].to_string())
        .collect();
    assert_eq!(wrong, Vec::<String>::new());
}

#[tokio::test]
async fn every_url_gets_its_verdict() {
    let contract = common::contract();
    let dns = Arc::new(FakeDns::new());
    for (host, addresses) in contract["dns"].as_object().unwrap() {
        dns.resolve(host, strings(addresses));
    }
    let guard = SafeFetchManager::with_resolver(dns);
    let policy = common::contract_policy();

    let vectors = contract["urls"].as_array().unwrap();
    assert_eq!(vectors.len(), 84);
    let mut wrong = Vec::new();
    for vector in vectors {
        let url = vector["url"].as_str().unwrap();
        let actual = match guard.vet(url, Some(&policy)).await {
            Ok(_) => "ok".to_owned(),
            Err(error) => error.reason().map(|reason| reason.as_str().to_owned()).unwrap(),
        };
        if actual != vector["verdict"].as_str().unwrap() {
            wrong.push(format!("{url:?}: {actual}, expected {}", vector["verdict"]));
        }
    }
    assert_eq!(wrong, Vec::<String>::new());
}

#[test]
fn the_redirect_statuses_are_the_contract_ones() {
    let contract = common::contract();
    let statuses: Vec<u16> = contract["redirect_statuses"]
        .as_array()
        .unwrap()
        .iter()
        .map(|status| u16::try_from(status.as_u64().unwrap()).unwrap())
        .collect();
    assert_eq!(urls::REDIRECT_STATUSES.to_vec(), statuses);
}

#[test]
fn every_redirect_resolves_the_same_way() {
    let contract = common::contract();
    let vectors = contract["redirects"].as_array().unwrap();
    assert_eq!(vectors.len(), 24);
    let mut wrong = Vec::new();
    for vector in vectors {
        let (base, location) = (vector["base"].as_str().unwrap(), vector["location"].as_str().unwrap());
        let actual = urls::resolve_redirect(base, location);
        let matches = match (&actual, vector["next"].as_str(), vector["refused"].as_str()) {
            (Ok(next), Some(expected), None) => next == expected,
            (Err(error), None, Some(refused)) => {
                error.reason().map(safe_fetch_for_rust_laravel::Reason::as_str) == Some(refused)
            }
            _ => false,
        };
        if !matches {
            wrong.push(format!("{base} + {location:?}: {actual:?}"));
        }
    }
    assert_eq!(wrong, Vec::<String>::new());
}
