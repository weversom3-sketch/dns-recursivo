//! Revolution DNS, DNS recursivo do provedor: servidor UDP/TCP com controle de acesso,
//! cache, lista de bloqueio e métricas, sobre as bibliotecas do Hickory DNS.

pub mod acl;
pub mod blocklist;
pub mod cache;
pub mod compacto;
pub mod config;
pub mod dnstap;
pub mod metrics;
pub mod server;
pub mod upstream;
pub mod motor;
