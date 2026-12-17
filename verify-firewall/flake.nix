# 验证 discussions#3391 最后一条回复的推断：
#   stack: system 的 TCP 失败不是 proxy: 的问题，而是 NixOS 默认防火墙
#   把 sing-tun 改写后写回 tun 的 SYN（新连接 -> INPUT refuse 链 DROP）丢了。
#
# 三个 check：
#   1) systemStackDefaultFw ：stack: system + 默认防火墙 -> TCP 失败；
#      抓包应只见 SYN 重传无 SYN-ACK；journalctl -k 应出现 refused connection；
#      lo:1080 上不应有连接（handler 没被调用）。
#   2) systemStackTrusted   ：stack: system + trustedInterfaces=[tun-alice] -> TCP/UDP 都通。
#   3) systemStackUdpOnly   ：stack: system + 默认防火墙，只测 UDP -> 应该通
#      （UDP 在用户态处理，不经过内核监听端口）。
#
# 运行（需要 KVM）：
#   nix build .#checks.x86_64-linux.systemStackDefaultFw --print-build-logs
{
  description = "verify: system stack TCP blocked by NixOS firewall (mihomo#3391)";

  inputs = {
    nixpkgs.url = "https://channels.nixos.org/nixos-unstable/nixexprs.tar.zst";
  };

  outputs = { self, nixpkgs }:
    let
      system = "x86_64-linux";
      pkgs = nixpkgs.legacyPackages.${system};

      # TCP/UDP echo 脚本（与 flake.nix feasibility 的一致，拆开 TCP / UDP）
      tcpScript = ''
        import socket
        HOST='192.168.50.2'; PORT=9999
        s=socket.create_connection((HOST,PORT),timeout=10)
        s.sendall(b'tcp-hello'); s.shutdown(socket.SHUT_WR)
        d=bytes()
        while True:
            x=s.recv(4096)
            if not x: break
            d+=x
        assert d==b'tcp-hello', d
        print('TCP_OK')
      '';
      udpScript = ''
        import socket
        HOST='192.168.50.2'; PORT=9999
        u=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); u.settimeout(10)
        u.sendto(b'udp-hello',(HOST,PORT))
        data,_=u.recvfrom(4096)
        assert data==b'udp-hello', data
        print('UDP_OK')
      '';

      mkTest = name: routerOpts: testScript: pkgs.testers.runNixOSTest {
        inherit name testScript;
        nodes = {
          router = import ./router.nix routerOpts;
          target = ./target.nix;
        };
      };

      commonWait = ''
        start_all()
        router.wait_for_unit("multi-user.target")
        target.wait_for_unit("multi-user.target")
        target.wait_for_unit("echo-server.service")
        router.wait_for_unit("mihomo-user.service")
        router.wait_for_unit("mihomo-system.service")
        router.wait_until_succeeds("ip link show tun-alice >/dev/null 2>&1", timeout=60)
        # sing-tun 对直连子网默认走 main；目标 192.168.50.2 在 eth1 直连段上，
        # 不加这条规则 alice 的流量根本不会进 tun（与主仓 feasibility 测试同此处理）
        router.succeed("ip rule add pref 7500 uidrange 1001-1001 lookup 2100")
        print(router.succeed("ip rule show"))
        router.succeed("cat > /tmp/tcp.py <<'PYEOF'\n" + """${tcpScript}""" + "PYEOF\n")
        router.succeed("cat > /tmp/udp.py <<'PYEOF'\n" + """${udpScript}""" + "PYEOF\n")
      '';
    in
    {
      checks.${system} = {

        # ---------------------------------------------------------------
        # 1) stack: system + 默认防火墙：TCP 应失败，且证据指向防火墙
        # ---------------------------------------------------------------
        systemStackDefaultFw = mkTest "verify-system-stack-default-fw"
          { stack = "system"; logRefused = true; }
          ''
            ${commonWait}

            # 防火墙确实在跑（nftables/iptables 规则存在）
            print("=== [diag] firewall active ===")
            print(router.succeed("systemctl is-active nftables.service iptables.service 2>/dev/null || true"))
            print(router.succeed("nft list ruleset 2>/dev/null | head -80 || iptables -S 2>/dev/null | head -40 || true"))

            # 抓包：tun-alice（看 SYN 是否重传无响应）+ lo:1080（看 handler 是否被调用）
            router.succeed("tcpdump -ni tun-alice -l > /tmp/tun.log 2>&1 & tcpdump -ni lo port 1080 -l > /tmp/lo.log 2>&1 & sleep 1; echo tcpdump-started")

            print("=== alice TCP via tun (expect FAIL: firewall drops rewritten SYN) ===")
            failed = False
            try:
                out = router.succeed("runuser -u alice -- python3 /tmp/tcp.py")
                print("UNEXPECTED SUCCESS:", out)
            except Exception as e:
                failed = True
                print("TCP failed as expected:", e)

            router.succeed("sleep 1; pkill tcpdump || true; sleep 1")
            print("=== [diag] tcpdump tun-alice ===")
            tun_log = router.succeed("cat /tmp/tun.log || true")
            print(tun_log)
            print("=== [diag] tcpdump lo:1080 ===")
            lo_log = router.succeed("cat /tmp/lo.log || true")
            print(lo_log)

            assert failed, "expected TCP to fail with default firewall"

            # 证据 1：tun-alice 上应有 SYN 重传且无 SYN-ACK（198.19.0.2 -> 198.19.0.1）
            assert "198.19.0.2" in tun_log and "198.19.0.1" in tun_log, \
              "no rewritten SYN seen on tun-alice:\\n" + tun_log
            assert "Flags [S.]" not in tun_log, \
              "unexpected SYN-ACK on tun-alice (kernel listener replied?):\\n" + tun_log

            # 证据 2：lo:1080 上没有任何连接（handler 没被调用，proxy: 无关）
            lo_syms = [l for l in lo_log.splitlines() if "Flags [S" in l]
            assert lo_syms == [], \
              "unexpected connections on lo:1080 (handler WAS called?):\\n" + lo_log

            # 证据 3：内核防火墙日志出现 refused connection，方向 IN=tun-alice
            print("=== [diag] journalctl -k refused connection ===")
            klog = router.succeed("journalctl -k --no-pager | grep -i 'refused connection' || true")
            print(klog)
            assert "tun-alice" in klog, "no refused-connection log for tun-alice:\\n" + klog
            assert "198.19.0.1" in klog, "refused-connection log lacks dst 198.19.0.1:\\n" + klog

            print("VERIFIED: system-stack TCP dropped by firewall (SYN retransmit, no SYN-ACK, "
                  "handler never called, kernel refused-connection log matches)")
          '';

        # ---------------------------------------------------------------
        # 2) stack: system + trustedInterfaces=[tun-alice]：TCP/UDP 都应通
        # ---------------------------------------------------------------
        systemStackTrusted = mkTest "verify-system-stack-trusted"
          { stack = "system"; trusted = true; }
          ''
            ${commonWait}

            print("=== firewall trustedInterfaces ===")
            print(router.succeed("nft list ruleset 2>/dev/null | grep -A2 -i tun-alice || iptables -S 2>/dev/null | grep -i tun || true"))

            print("=== alice TCP via tun, trusted (expect TCP_OK) ===")
            out = router.succeed("runuser -u alice -- python3 /tmp/tcp.py")
            print(out)
            assert "TCP_OK" in out

            print("=== alice UDP via tun, trusted (expect UDP_OK) ===")
            out = router.succeed("runuser -u alice -- python3 /tmp/udp.py")
            print(out)
            assert "UDP_OK" in out

            # 强证明：停掉用户 mihomo 后流量必须失败（确实走了 proxy 路径）
            router.succeed("systemctl stop mihomo-user.service")
            router.fail("runuser -u alice -- python3 /tmp/tcp.py")

            print("VERIFIED: with tun-alice trusted, system-stack TCP+UDP work end-to-end")
          '';

        # ---------------------------------------------------------------
        # 3) stack: system + 默认防火墙，只测 UDP：应通（UDP 用户态处理）
        # ---------------------------------------------------------------
        systemStackUdpOnly = mkTest "verify-system-stack-udp-only"
          { stack = "system"; }
          ''
            ${commonWait}

            print("=== alice UDP via tun, default firewall (expect UDP_OK) ===")
            out = router.succeed("runuser -u alice -- python3 /tmp/udp.py")
            print(out)
            assert "UDP_OK" in out

            print("=== then TCP (expect FAIL, same as check 1) ===")
            failed = False
            try:
                router.succeed("runuser -u alice -- python3 /tmp/tcp.py")
            except Exception:
                failed = True
            assert failed, "expected TCP to still fail"

            print("VERIFIED: system-stack UDP works without firewall change (user-space), "
                  "TCP still blocked")
          '';
        # ---------------------------------------------------------------
        # 4) stack: mips + 默认防火墙：TCP/UDP 都应通（用户态 accept，不经内核监听）
        # ---------------------------------------------------------------
        systemStackMips = mkTest "verify-mips-stack"
          { stack = "mips"; }
          ''
            ${commonWait}

            print("=== mihomo log (确认 ip stack) ===")
            print(router.succeed("journalctl -u mihomo-system.service -n 30 --no-pager | grep -i 'stack\\|listening' || true"))

            print("=== alice TCP via tun, mips + default firewall (expect TCP_OK) ===")
            out = router.succeed("runuser -u alice -- python3 /tmp/tcp.py")
            print(out)
            assert "TCP_OK" in out

            print("=== alice UDP via tun, mips + default firewall (expect UDP_OK) ===")
            out = router.succeed("runuser -u alice -- python3 /tmp/udp.py")
            print(out)
            assert "UDP_OK" in out

            print("VERIFIED: mips stack works with default firewall (user-space TCP)")
          '';
      };    };
}
