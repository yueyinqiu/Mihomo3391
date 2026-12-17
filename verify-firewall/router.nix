# 参数化的 router 节点（基于 ../test/router.nix 复制，仅改 stack 与防火墙两处）。
# stack  : mihomo listeners/tun 的 ip stack（"system" / "gvisor"）
# trusted: 是否把 tun-alice 加入 networking.firewall.trustedInterfaces
# logRefused: 是否打开 networking.firewall.logRefusedConnections
{ stack ? "system", trusted ? false, logRefused ? false }: { config, lib, pkgs, ... }:

let
  # 系统级 mihomo：与 test/router.nix 相同，只是 stack 参数化
  mihomo-system-config = pkgs.writeText "mihomo-system.yaml" ''
    log-level: debug
    mode: rule
    ipv6: false
    dns:
      enable: false
    listeners:
      - name: tun-alice
        type: tun
        device: tun-alice
        stack: ${stack}
        auto-route: true
        strict-route: true
        dns-hijack: []
        inet4-address: [198.19.0.1/30]
        include-uid: [1001]
        iproute2-table-index: 2100
        iproute2-rule-index: 8000
        proxy: alice-upstream
    proxies:
      - name: alice-upstream
        type: socks5
        server: 127.0.0.1
        port: 1080
        udp: true
  '';

  # 用户 mihomo：与 test/router.nix 相同
  mihomo-user-config = pkgs.writeText "mihomo-user.yaml" ''
    log-level: debug
    mode: global
    ipv6: false
    dns:
      enable: false
    mixed-port: 1080
    allow-lan: false
  '';
in
{
  boot.kernelModules = [ "tun" ];
  boot.kernel.sysctl = {
    "net.ipv4.ip_forward" = 1;
    "net.ipv6.conf.all.forwarding" = 1;
  };

  virtualisation.vlans = [ 1 ];

  networking.interfaces.eth1.ipv4.addresses = [
    { address = "192.168.50.1"; prefixLength = 24; }
  ];

  # ---- 防火墙实验变量 ----
  networking.firewall.enable = true;          # 默认本来就开着，显式写出来
  networking.firewall.logRefusedConnections = lib.mkDefault logRefused;
  networking.firewall.trustedInterfaces = lib.mkIf trusted [ "tun-alice" ];

  environment.systemPackages = [ pkgs.python3 pkgs.iproute2 pkgs.tcpdump ];

  users.users.alice = {
    isNormalUser = true;
    uid = 1001;
    description = "test user whose traffic is routed by UID";
  };
  users.users.alicesvc = {
    isSystemUser = true;
    uid = 1002;
    group = "alicesvc";
    shell = pkgs.bash;
    description = "dedicated uid for the per-user mihomo";
  };
  users.groups.alicesvc = { };

  systemd.services.mihomo-system = {
    wantedBy = [ "multi-user.target" ];
    after = [ "network.target" ];
    serviceConfig = {
      StateDirectory = "mihomo-system";
      ExecStart = "${pkgs.mihomo}/bin/mihomo -d /var/lib/mihomo-system -f /var/lib/mihomo-system/config.yaml";
      Restart = "on-failure";
      AmbientCapabilities = [ "CAP_NET_ADMIN" "CAP_NET_RAW" "CAP_NET_BIND_SERVICE" ];
    };
    preStart = ''
      install -m 644 ${mihomo-system-config} /var/lib/mihomo-system/config.yaml
    '';
  };

  systemd.services.mihomo-user = {
    wantedBy = [ "multi-user.target" ];
    after = [ "network.target" ];
    serviceConfig = {
      User = "alicesvc";
      Group = "alicesvc";
      StateDirectory = "mihomo-user";
      ExecStart = "${pkgs.mihomo}/bin/mihomo -d /var/lib/mihomo-user -f /var/lib/mihomo-user/config.yaml";
      Restart = "on-failure";
    };
    preStart = ''
      install -m 644 -o alicesvc -g alicesvc ${mihomo-user-config} /var/lib/mihomo-user/config.yaml
    '';
  };
}