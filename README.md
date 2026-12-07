# Prova 05: Simulação de Ataque de Negação de Serviço (DoS) e Implementação de Defesa com Firewall

Disciplina: Segurança da Informação, IFTM
Aluno: Augusto Alex Caixeta Silva
Professor: Junio Moreira (junio-moreira-dev)
Data: dezembro de 2026

> [!IMPORTANT]
> Este trabalho foi feito por inteiro em um ambiente de laboratório controlado e isolado. As duas máquinas virtuais rodam no VirtualBox, em uma rede Host-Only sem saída para a internet, e são de minha propriedade. O objetivo é apenas acadêmico, para estudar na prática como o ataque funciona e como as defesas o impedem.

> [!WARNING]
> Aviso ético. Todo o procedimento foi executado em ambiente de laboratório isolado, montado no VirtualBox, usando uma rede Host-Only (`vboxnet0`) sem contato com a internet ou com a rede física. As duas máquinas virtuais são de minha propriedade e foram criadas apenas para fins didáticos. Nenhum sistema de terceiros foi alvo. Reproduzir estas técnicas contra sistemas de terceiros sem autorização configura crime, conforme a Lei nº 12.737/2012 (Lei Carolina Dieckmann).

## 1. Objetivo

Este trabalho demonstra o impacto de um ataque de Negação de Serviço (DoS) do tipo SYN Flood contra a disponibilidade de um servidor web e, em seguida, aplica e valida duas camadas de defesa que restabelecem o serviço mesmo com o ataque em andamento.

- SYN cookies, uma proteção de kernel que responde às requisições SYN sem consumir a fila de conexões e neutraliza a exaustão de recursos do SYN Flood.
- Firewall com iptables, que aplica controle de taxa de novas conexões (rate limiting) e descarta com registro em log o tráfego abusivo.

## 2. Ambiente e Topologia

O laboratório tem duas máquinas virtuais em uma rede Host-Only chamada `vboxnet0` (192.168.56.0/24), isolada da internet. Durante o ataque, toda a comunicação acontece por essa rede.

| Papel | Sistema | IP na vboxnet0 | Interface | Ferramentas |
|---|---|---|---|---|
| Atacante | Kali Linux 2026.3 | 192.168.56.10 | eth0 | hping3 |
| Alvo | TurnKey LAMP (Debian 13 Trixie) | 192.168.56.20 | eth0 | Apache, iptables, SYN cookies |

```
          Rede Host-Only "vboxnet0" (192.168.56.0/24), ISOLADA

   [ Kali Linux ]                              [ TurnKey LAMP ]
     Atacante                                       Alvo
   192.168.56.10  ===== SYN Flood (porta 80) =====> 192.168.56.20
      eth0                                            eth0
```

O servidor alvo é uma appliance pronta do TurnKey Linux com a pilha LAMP (Linux, Apache, MySQL, PHP), com o Apache já servindo na porta 80.

Configuração de rede do atacante (Kali). O NetworkManager apagava o endereço atribuído na mão, então a interface foi retirada do seu controle e o IP foi fixado.

```bash
sudo nmcli dev set eth0 managed no
sudo ip addr flush dev eth0
sudo ip addr add 192.168.56.10/24 dev eth0
sudo ip link set eth0 up
```

No alvo, o IP `192.168.56.20/24` foi definido como estático pelo Confconsole do TurnKey.

A conectividade na rede isolada foi confirmada do Kali, com o servidor web respondendo.

```bash
curl -I http://192.168.56.20
```

O retorno `HTTP/1.1 200 OK` (Server: Apache) prova o acesso ao alvo antes do ataque.

![curl -I do Kali para o alvo retornando HTTP 200](evidencias/01-conectividade-curl.png)

## 3. Etapa 1: Demonstração do Ataque

### 3.1 Estado base do servidor (no alvo)

Antes do ataque, o servidor foi monitorado em repouso.

```bash
uptime
ss -tan state syn-recv | wc -l
sysctl net.ipv4.tcp_syncookies
```

O resultado mostrou carga baixíssima (`load average: 0.01`), apenas 1 conexão no estado `SYN_RECV` e a proteção `net.ipv4.tcp_syncookies = 1` ativa.

![Estado base do servidor com carga baixa e 1 conexão em SYN_RECV](evidencias/02-baseline-estado.png)

O tempo de resposta HTTP, medido do Kali, foi de 0,04s.

```bash
time curl -s -o /dev/null http://192.168.56.20
```

![Tempo de resposta HTTP de 0,04s antes do ataque](evidencias/03-baseline-tempo-resposta.png)

### 3.2 Exposição da vulnerabilidade (no alvo)

Para evidenciar o impacto do SYN Flood, a proteção de kernel foi desabilitada por um momento.

```bash
sysctl -w net.ipv4.tcp_syncookies=0
```

### 3.3 Execução do ataque (no Kali)

```bash
sudo hping3 -S --flood -p 80 192.168.56.20
```

Os parâmetros significam o seguinte. O `-S` envia pacotes com a flag SYN. O `--flood` dispara o mais rápido possível, sem aguardar respostas. O `-p 80` direciona o ataque para a porta do Apache. A ferramenta entrou em `flood mode`.

![hping3 disparando o SYN Flood em flood mode](evidencias/04-ataque-hping3.png)

### 3.4 Comprovação da degradação (durante o ataque)

Com o ataque ativo, o monitoramento no alvo mostrou a exaustão de recursos.

```bash
ss -tan state syn-recv | wc -l
uptime
```

As conexões em `SYN_RECV` saltaram de 1 para 516 e a carga do sistema subiu para 1.57 em uma VM de 1 vCPU, ou seja, o processador ficou saturado.

![516 conexões em SYN_RECV e load average de 1.57 durante o ataque](evidencias/05-impacto-synrecv-load.png)

O serviço degradou, com o tempo de resposta HTTP subindo cerca de seis vezes em relação ao estado base.

![Tempo de resposta HTTP de 0,24s durante o ataque](evidencias/06-impacto-curl.png)

Conclusão da Etapa 1. Sem a proteção adequada, o SYN Flood esgotou a fila de conexões e saturou o servidor em segundos.

## 4. Etapa 2: Defesas

### 4.1 Defesa A: SYN cookies (no alvo)

A proteção de kernel foi reativada, com o ataque ainda em andamento.

```bash
sysctl -w net.ipv4.tcp_syncookies=1
```

Validação. Na hora, o número de conexões em `SYN_RECV` voltou para 1, mesmo com o `hping3` disparando, porque os SYN cookies respondem às requisições sem manter estado na fila. O serviço voltou a responder às requisições legítimas com `HTTP 200`.

```bash
ss -tan state syn-recv | wc -l
time curl -s -o /dev/null http://192.168.56.20
```

![SYN cookies reativados e SYN_RECV de volta a 1 com o ataque em andamento](evidencias/07-syncookies-recuperacao.png)

![Serviço respondendo às requisições legítimas com o SYN cookies ativo](evidencias/08-curl-mitigado.png)

### 4.2 Defesa B: Firewall com iptables (rate limiting e DROP)

Para descartar o tráfego abusivo já na entrada e registrar a ação do firewall, foram aplicadas as regras abaixo no alvo.

```bash
# Aceita ate 25 novas conexoes por segundo na porta 80, com rajada de 50
iptables -A INPUT -p tcp --dport 80 -m state --state NEW \
  -m limit --limit 25/sec --limit-burst 50 -j ACCEPT

# Registra em log o excedente
iptables -A INPUT -p tcp --dport 80 -m state --state NEW \
  -j LOG --log-prefix "DOS_DROP: "

# Descarta o excedente
iptables -A INPUT -p tcp --dport 80 -m state --state NEW -j DROP
```

> [!NOTE]
> A regra `-m limit --limit 25/sec --limit-burst 50` funciona como um balde de fichas. Ela libera até 25 novas conexões por segundo, com uma rajada inicial de 50. O que passar disso cai nas regras seguintes, que registram (LOG) e descartam (DROP) o pacote. Assim o tráfego legítimo, de baixo volume, continua passando, enquanto o flood é bloqueado.

Validação. Ao disparar o ataque de novo por alguns segundos, a contagem de pacotes do firewall comprovou o bloqueio.

```bash
iptables -L -n -v
```

A regra de ACCEPT contabilizou 486 pacotes dentro do limite, enquanto a regra de DROP descartou 46.322 pacotes do ataque.

![Contadores do iptables com 486 pacotes aceitos e 46.322 descartados](evidencias/09-iptables-regras.png)

Os registros do firewall confirmam o descarte e identificam a origem, o destino e a flag SYN dos pacotes bloqueados.

```bash
dmesg | grep DOS_DROP | tail
```

As linhas `DOS_DROP: ... SRC=192.168.56.10 DST=192.168.56.20 ... PROTO=TCP ... DPT=80 ... SYN` mostram, no servidor, cada pacote do ataque descartado e registrado.

![Logs DOS_DROP do firewall no dmesg](evidencias/10-logs-dos-drop.png)

## 5. Conclusão

| Cenário | SYN_RECV | Situação do serviço |
|---|---|---|
| Sem proteção, sob ataque | 516 | Degradado, com carga 1.57 em 1 vCPU |
| Com SYN cookies | 1 | Disponível, mesmo sob ataque |
| Com SYN cookies e iptables | 1 | 46.322 pacotes descartados e serviço disponível |

O SYN Flood, sem proteção, esgotou a fila de conexões do servidor e degradou o serviço. A ativação dos SYN cookies restabeleceu a disponibilidade na hora, por tratar as requisições sem consumir recursos. O firewall com iptables acrescentou uma camada de rate limiting que descartou e registrou o tráfego abusivo na entrada. As duas defesas juntas mantiveram a aplicação disponível mesmo com o ataque em andamento, que era o objetivo da atividade.

## 6. Artefatos e Submissão

- Evidências com os prints das etapas na pasta [evidencias](./evidencias)
- Script com as regras do firewall em [config/iptables-regras.sh](./config/iptables-regras.sh)
- Link de submissão no Moodle: https://ava.iftm.edu.br/mod/assign/view.php?id=225492
