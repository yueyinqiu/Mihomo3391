# 验证：stack: system 的 TCP 失败是 NixOS 防火墙丢 SYN（mihomo#3391）

对 discussions/3391 最后一条回复（QuantIntellect）的推断做实证验证。
基于 `../test/`（feasibility）复制，只把系统 mihomo 的 tun `stack` 改成 `system`，
并参数化防火墙设置。原有文件未改动。

## 运行（需要 KVM）

```sh
nix build .#checks.x86_64-linux.systemStackDefaultFw --print-build-logs
nix build .#checks.x86_64-linux.systemStackTrusted   --print-build-logs
nix build .#checks.x86_64-linux.systemStackUdpOnly   --print-build-logs
nix build .#checks.x86_64-linux.systemStackMips      --print-build-logs
```

注意：与主仓 feasibility 相同，需要手动 `ip rule add pref 7500 uidrange 1001-1001 lookup 2100`
把 alice 流量拉进 tun（目标 192.168.50.2 在 eth1 直连段，sing-tun 直连子网默认走 main）。

## 结果（2026-12-17，三个 check 全部通过）

### 1) systemStackDefaultFw：stack: system + 默认防火墙 → TCP 失败，证据链完整

- alice 的 TCP 连接超时（`TimeoutError: timed out`）。
- tun-alice 抓包：改写的 SYN 反复重传、**无 SYN-ACK**：
  `198.19.0.2.10000 > 198.19.0.1.<随机端口>: Flags [S]`（每 ~1s 一次）。
- **lo:1080 上 0 个包**：连接根本没到 mihomo 的 handler，`proxy:` 配置无关。
- `networking.firewall.logRefusedConnections = true` 后内核日志：
  ```
  refused connection: IN=tun-alice OUT= MAC= SRC=198.19.0.2 DST=198.19.0.1
    LEN=60 ... PROTO=TCP SPT=10000 DPT=35271 ... SYN URGP=0
  ```
  与回复中的预测逐字吻合（INPUT 链、refuse DROP、IN=tun-alice 的新 SYN）。

### 2) systemStackTrusted：trustedInterfaces 加 tun-alice → 全通

- `TCP_OK` + `UDP_OK`。
- 停掉 per-user mihomo 后 TCP 失败（`connection refused` 到 127.0.0.1:1080），
  证明确实走 proxy 路径。

### 3) systemStackUdpOnly：默认防火墙、只测 UDP → UDP 通

- `UDP_OK`（UDP 在用户态处理，不经过内核监听端口，防火墙 INPUT 不参与）。
- 同一台机器上随后测 TCP 仍失败 —— 反事实推论也成立。

### 4) systemStackMips：stack: mips + 默认防火墙 → 全通

- mihomo 日志确认 `ip stack: Mips`；`TCP_OK` + `UDP_OK`。
- mips 的 TCP 在用户态 accept 后直接交给 handler，不经内核监听，防火墙无关。

## 结论

`stack: system` 下 TCP 走「内核监听端口 + SYN 改写」路径，NixOS 默认防火墙的
INPUT 链把这个改写后的新 SYN DROP 掉；gvisor/mips 在用户态收 TCP 所以没事。
修法：`networking.firewall.trustedInterfaces = [ "tun-xxx" ]`（代价是绕过 INPUT 过滤），
或改用 gvisor/mips。