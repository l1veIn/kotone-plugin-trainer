//! `kotone-plugin-trainer` 库入口：单机游戏数值修改器（纯用户态、网游/反作弊黑名单拦截）。

pub mod backend;
pub mod bridge;
pub mod ct_parser;
pub mod engine;
pub mod manifest;
pub mod model;
pub mod safety;
pub mod storage;
pub mod tools;
pub mod win_backend;
