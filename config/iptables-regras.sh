#!/bin/bash
# Prova 05 - Regras de mitigacao de DoS (executar no ALVO TurnKey LAMP como root)
# Rate limiting + connlimit + SYN cookies + log de DROP na porta 80

# 1) Protecao de kernel - SYN cookies
sysctl -w net.ipv4.tcp_syncookies=1
sysctl -w net.ipv4.tcp_max_syn_backlog=2048
sysctl -w net.ipv4.tcp_synack_retries=2

# 2) Mantem conexoes ja estabelecidas
iptables -A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT

# 3) Rate limiting de NOVAS conexoes na porta 80
iptables -A INPUT -p tcp --dport 80 -m state --state NEW \
  -m limit --limit 25/second --limit-burst 50 -j ACCEPT

# 4) Limite de conexoes simultaneas por IP de origem
iptables -A INPUT -p tcp --dport 80 -m connlimit --connlimit-above 20 \
  -j LOG --log-prefix "DOS_CONNLIMIT_DROP: "
iptables -A INPUT -p tcp --dport 80 -m connlimit --connlimit-above 20 -j DROP

# 5) Loga e descarta o excedente de SYN
iptables -A INPUT -p tcp --dport 80 -m state --state NEW \
  -j LOG --log-prefix "DOS_RATE_DROP: "
iptables -A INPUT -p tcp --dport 80 -m state --state NEW -j DROP

echo "Regras aplicadas:"
iptables -L -n -v --line-numbers
