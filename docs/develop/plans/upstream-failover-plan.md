# 代理上游故障转移计划

修订日期：2026-12-25。状态：**主体已实施**（多上游、4 种负载均衡策略、被动 CAS 半开熔断、主动健康检查与生命周期对齐、建连/幂等故障转移重试已落地）。

## 功能（目标）

`proxy_pass` 支持多个上游地址：健康检查 + 负载均衡 + 故障转移。上游不可达时自动摘除并切到备节点，恢复后自动加回。

## 已实现要点

- [x] 配置：`proxy_pass` 支持单字符串或字符串数组（兼容既有配置），新增 `proxy_upstream`（`policy`、`weights`、`max_fails`、`fail_timeout`、`retry`、`health_check`）并接入 `config/internal/validate` 校验。
- [x] 健康检查：被动检查支持 `max_fails`/`fail_timeout` 与 `atomic.Bool` CAS 单票半开探活防惊群；主动探测支持 `health_check` 并在 `AfterListen`/`AfterStop` 中按 `context.WithCancel` 启停防 reload 协程泄漏。
- [x] 负载策略：抽象 `Selector` 接口，内置 `round_robin`、`weighted_rr`（平滑加权轮询）、`least_conn`、`ip_hash`，含全挂兜底防雪崩；底层空闲连接池继续按单节点地址 + TLS 策略分桶复用。
- [x] 失败语义：建连/TLS 握手失败所有方法（含 `POST`）均可安全切换节点重试；已发送请求后读失败仅幂等方法（`GET`/`HEAD`/`OPTIONS`/`PUT`/`DELETE`/`TRACE`）重试；全部失败走 `DialFailureResponse` 兜底错误页。

## 前置依赖

- [7-proxy.md](../../feature/7-proxy.md) 的上游连接池（已完成）——故障转移在池之上扩展。

## 开放问题

- 会话保持（按客户端 IP/cookie 粘滞）是否纳入首版。
- 健康检查的探测请求路径与判定标准配置化程度。
