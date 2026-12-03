from datetime import datetime
from pathlib import Path
import re

from scapy.all import rdpcap, IP, TCP, UDP, Raw, DNS, DNSQR, DNSRR


# Configurações
ARQUIVO = "captura.pcap"

MARCADOR = "EVENTO_SUSPEITO"

PORTA_UDP_SERVIDOR = 9001

LIMITE_UDP = 10
JANELA_UDP = 5

LIMITE_403 = 3
JANELA_403 = 60


FLAGS = {
    "S": "Solicitação de conexão",
    "SA": "Aceitação da conexão",
    "A": "Confirmação de recebimento",
    "PA": "Transmissão de dados",
    "FA": "Finalização da conexão",
    "R": "Reinicialização da conexão",
    "RA": "Reinicialização da conexão",
}


STATUS = {
    "200": "Sucesso",
    "301": "Redirecionamento",
    "302": "Redirecionamento",
    "403": "Acesso proibido",
    "404": "Recurso não encontrado",
    "500": "Erro interno do servidor",
}


registros = []
dns = []
alertas = []
fluxos_tcp = {}


#Funções auxiliares
def hora(tempo):
    return datetime.fromtimestamp(tempo).strftime("%H:%M:%S")


def mascarar(valor):
    if len(valor) <= 4:
        return "[MASCARADO]"

    return valor[:2] + "*" * (len(valor) - 4) + valor[-2:]


#Leitura e análise dos pacotes

def carregar_pacotes():

    if not Path(ARQUIVO).exists():
        print(f"Arquivo {ARQUIVO} não encontrado.")
        return

    pacotes = rdpcap(ARQUIVO)

    print(f"Pacotes encontrados: {len(pacotes)}")

    for numero, p in enumerate(pacotes, start=1):

        if IP not in p:
            continue

        registro = {
            "numero": numero,
            "t": float(p.time),
            "horario": hora(float(p.time)),
            "origem": p[IP].src,
            "destino": p[IP].dst,
            "protocolo": "Outro",
            "porta_origem": None,
            "porta_destino": None,
            "flag": "",
            "flag_significado": "",
            "status_http": "",
            "status_significado": "",
            "tamanho": len(p),
            "texto": "",
        }

        # Identifica TCP
        if TCP in p:

            registro["protocolo"] = "TCP"
            registro["porta_origem"] = p[TCP].sport
            registro["porta_destino"] = p[TCP].dport

            registro["flag"] = str(p[TCP].flags)
            registro["flag_significado"] = FLAGS.get(
                registro["flag"], ""
            )

        # Identifica UDP
        elif UDP in p:

            registro["protocolo"] = "UDP"
            registro["porta_origem"] = p[UDP].sport
            registro["porta_destino"] = p[UDP].dport

        # Extrai o conteúdo do pacote
        if Raw in p:

            registro["texto"] = bytes(p[Raw].load).decode(
                "utf-8", errors="replace"
            )

        # Identifica respostas HTTP
        texto = registro["texto"]

        if texto.startswith("HTTP/"):

            partes = texto.split()

            if len(partes) >= 2:

                codigo = partes[1]

                registro["status_http"] = codigo
                registro["status_significado"] = STATUS.get(
                    codigo, ""
                )

        # Guarda os conteúdos das comunicações TCP
        if TCP in p and Raw in p:

            fluxo = (
                p[IP].src,
                p[TCP].sport,
                p[IP].dst,
                p[TCP].dport,
            )

            if fluxo not in fluxos_tcp:
                fluxos_tcp[fluxo] = []

            fluxos_tcp[fluxo].append(registro["texto"])

        # Identifica consultas e respostas DNS
        if DNS in p and DNSQR in p:

            nome = p[DNSQR].qname.decode(
                "utf-8", errors="replace"
            ).rstrip(".")

            if p[DNS].qr == 0:

                dns.append({
                    "horario": registro["horario"],
                    "tipo": "consulta",
                    "nome": nome,
                    "resposta": "",
                })

            else:

                resposta = ""

                if p[DNS].rcode == 3:
                    resposta = "Domínio não encontrado"

                elif DNSRR in p:

                    resposta_dns = p[DNS].an

                    if resposta_dns:

                        valor = resposta_dns.rdata

                        if isinstance(valor, bytes):
                            valor = valor.decode(
                                "utf-8", errors="replace"
                            )

                        resposta = str(valor)

                dns.append({
                    "horario": registro["horario"],
                    "tipo": "resposta",
                    "nome": nome,
                    "resposta": resposta,
                })

        registros.append(registro)


#Funções de alertas

def criar_alerta(regra, inicio, fim, ips, ocorrencias, evidencia):

    return {
        "regra": regra,
        "periodo": hora(inicio) + " a " + hora(fim),
        "ips": ips,
        "ocorrencias": ocorrencias,
        "evidencia": evidencia,
    }


def verificar_janela(tempos, limite, janela):

    for inicio in tempos:

        ocorrencias = [
            tempo for tempo in tempos
            if inicio <= tempo <= inicio + janela
        ]

        if len(ocorrencias) >= limite:
            return ocorrencias

    return None


def gerar_alertas():

    alertas.clear()

    # Regra 1: marcador suspeito
    for r in registros:

        if MARCADOR in r["texto"]:

            alertas.append(
                criar_alerta(
                    "Marcador suspeito encontrado",
                    r["t"],
                    r["t"],
                    [r["origem"], r["destino"]],
                    1,
                    MARCADOR,
                )
            )

    # Regra 2: rajada UDP
    pacotes_udp = [
        r for r in registros
        if r["protocolo"] == "UDP"
        and r["porta_destino"] == PORTA_UDP_SERVIDOR
    ]

    origens = set(
        (
            r["origem"],
            r["porta_origem"],
            r["destino"],
            r["porta_destino"],
        )
        for r in pacotes_udp
    )

    for origem, porta_origem, destino, porta_destino in origens:

        tempos = sorted(
            r["t"] for r in pacotes_udp
            if r["origem"] == origem
            and r["porta_origem"] == porta_origem
            and r["destino"] == destino
            and r["porta_destino"] == porta_destino
        )

        ocorrencias = verificar_janela(
            tempos, LIMITE_UDP, JANELA_UDP
        )

        if ocorrencias:

            alertas.append(
                criar_alerta(
                    "Rajada de mensagens UDP",
                    ocorrencias[0],
                    ocorrencias[-1],
                    [origem, destino],
                    len(ocorrencias),
                    f"Mensagens enviadas para a porta {porta_destino}",
                )
            )

    # Regra 3: respostas HTTP 403 repetidas
    respostas_403 = [
        r for r in registros
        if r["status_http"] == "403"
    ]

    clientes = set(
        r["destino"] for r in respostas_403
    )

    for cliente in clientes:

        tempos = sorted(
            r["t"] for r in respostas_403
            if r["destino"] == cliente
        )

        ocorrencias = verificar_janela(
            tempos, LIMITE_403, JANELA_403
        )

        if ocorrencias:

            alertas.append(
                criar_alerta(
                    "Repetição de respostas HTTP 403",
                    ocorrencias[0],
                    ocorrencias[-1],
                    [cliente],
                    len(ocorrencias),
                    "Respostas 403 Forbidden recebidas",
                )
            )

    # Regra 4: credenciais em texto claro
    for fluxo, conteudos in fluxos_tcp.items():

        texto = "".join(conteudos)

        padrao_senha = re.search(
            r"(?:senha|password|pass)\s*=\s*([^&\s]+)",
            texto,
            re.IGNORECASE,
        )

        padrao_basic = re.search(
            r"Authorization:\s*Basic\s+([A-Za-z0-9+/=]+)",
            texto,
            re.IGNORECASE,
        )

        if padrao_senha:

            valor = padrao_senha.group(1)
            evidencia = "Senha: " + mascarar(valor)

        elif padrao_basic:

            evidencia = "Authorization: Basic [MASCARADO]"

        else:
            continue

        origem, porta_origem, destino, porta_destino = fluxo

        tempos = [
            r["t"] for r in registros
            if r["origem"] == origem
            and r["porta_origem"] == porta_origem
            and r["destino"] == destino
            and r["porta_destino"] == porta_destino
        ]

        alertas.append(
            criar_alerta(
                "Credencial em texto claro",
                min(tempos),
                max(tempos),
                [origem, destino],
                1,
                evidencia,
            )
        )

    return alertas


#Exibição dos resultados

def mostrar_resumo():

    if not registros:
        print("Nenhum pacote IP encontrado.")
        return

    inicio = registros[0]["t"]
    fim = registros[-1]["t"]

    total_tcp = sum(
        1 for r in registros if r["protocolo"] == "TCP"
    )

    total_udp = sum(
        1 for r in registros if r["protocolo"] == "UDP"
    )

    print("\n========== RESUMO ==========")
    print(f"Total de pacotes IP: {len(registros)}")
    print(f"Pacotes TCP: {total_tcp}")
    print(f"Pacotes UDP: {total_udp}")
    print(f"Início: {hora(inicio)}")
    print(f"Fim: {hora(fim)}")
    print(f"Duração: {fim - inicio:.2f} segundos")

    # Quantidade de pacotes por intervalo de 10 segundos
    print("\nPacotes por intervalo de 10 segundos:")

    intervalo = 10
    inicio_intervalo = inicio

    while inicio_intervalo <= fim:

        final_intervalo = inicio_intervalo + intervalo

        quantidade = sum(
            1 for r in registros
            if inicio_intervalo <= r["t"] < final_intervalo
        )

        print(
            f"{hora(inicio_intervalo)} - "
            f"{hora(final_intervalo)}: "
            f"{quantidade} pacotes"
        )

        inicio_intervalo = final_intervalo


def mostrar_pacotes():

    print("\n========== PACOTES ==========")

    for r in registros:

        print(
            f"[{r['numero']}] {r['horario']} | "
            f"{r['origem']}:{r['porta_origem']} -> "
            f"{r['destino']}:{r['porta_destino']} | "
            f"{r['protocolo']} | "
            f"Flags: {r['flag']} | "
            f"HTTP: {r['status_http']} | "
            f"Tamanho: {r['tamanho']} bytes"
        )


def mostrar_dns():

    print("\n========== DNS ==========")

    if not dns:
        print("Nenhuma consulta DNS observada.")
        return

    for registro in dns:

        print(
            f"[{registro['horario']}] "
            f"{registro['tipo'].upper()} | "
            f"{registro['nome']} | "
            f"{registro['resposta']}"
        )


def mostrar_alertas():

    print("\n========== ALERTAS ==========")

    if not alertas:
        print("Nenhum comportamento suspeito identificado.")
        return

    for a in alertas:

        print(f"\nRegra: {a['regra']}")
        print(f"Período: {a['periodo']}")
        print(f"IPs envolvidos: {', '.join(a['ips'])}")
        print(f"Ocorrências: {a['ocorrencias']}")
        print(f"Evidência: {a['evidencia']}")


# 4. Execução principal ----------

def main():

    print("\n========== ANÁLISE DO TRÁFEGO ==========")

    carregar_pacotes()

    if not registros:
        return

    gerar_alertas()

    mostrar_resumo()
    mostrar_pacotes()
    mostrar_dns()
    mostrar_alertas()

    print("\n========== FIM DA ANÁLISE ==========")


if __name__ == "__main__":
    main()