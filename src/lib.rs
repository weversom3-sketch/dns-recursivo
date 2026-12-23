//! Revolution DNS, DNS recursivo do provedor: servidor UDP/TCP com controle de acesso,
//! cache, lista de bloqueio, métricas e motor de resolução próprio.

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
