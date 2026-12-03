import csv
from datetime import datetime, timezone
from pathlib import Path
from auditor.canais import estimar_canal_wifi


def limpar_relatorios_antigos(
    pasta: str = "relatorios",
    prefixo: str = "tablet_wifi_",
    manter_ultimos: int = 10,
) -> list[str]:
    if manter_ultimos < 1:
        return []
    dir_saida = Path(pasta).expanduser()
    if not dir_saida.exists():
        return []

    arquivos = sorted(
        [p for p in dir_saida.glob(f"{prefixo}*") if p.is_file()],
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    removidos: list[str] = []
    for arq in arquivos[manter_ultimos * 2 :]:
        arq.unlink(missing_ok=True)
        removidos.append(str(arq))
    return removidos


def calcular_saude_ambiente(auditorias: list[dict], analise_canais: dict) -> dict:
    total = len(auditorias)
    if total == 0:
        return {
            "indice_saude": 0,
            "classificacao_ambiente": "sem_dados",
            "percentual_sinal_util": 0.0,
            "total_alertas": 0,
            "canais_sobrepostos_24ghz": 0,
            "ssids_repetidos_qtd": 0,
        }

    sinal_util = 0
    total_alertas = 0
    soma_pontuacao = 0.0

    for item in auditorias:
        pol = item.get("politica_seguranca", {})
        diag = item.get("diagnostico_sinal", {})
        qualidade = (diag.get("qualidade_sinal") or "").lower()
        if qualidade in {"excelente", "boa", "razoavel"}:
            sinal_util += 1
        total_alertas += len(pol.get("alertas") or [])
        soma_pontuacao += float(pol.get("pontuacao_seguranca", 0))

    pct_sinal = round((sinal_util / total) * 100, 1)
    media_pol = soma_pontuacao / total
    sobrepostos_qtd = len(analise_canais.get("sobreposicao_24ghz") or {})
    repetidos_qtd = len(analise_canais.get("ssids_repetidos") or [])

    indice = round(max(0.0, min(100.0, (media_pol * 0.6) + (pct_sinal * 0.4) - (sobrepostos_qtd * 5) - (total_alertas * 2))), 1)

    if indice >= 80:
        classificacao = "saudavel"
    elif indice >= 55:
        classificacao = "atencao"
    else:
        classificacao = "critico"

    return {
        "indice_saude": indice,
        "classificacao_ambiente": classificacao,
        "percentual_sinal_util": pct_sinal,
        "total_alertas": total_alertas,
        "canais_sobrepostos_24ghz": sobrepostos_qtd,
        "ssids_repetidos_qtd": repetidos_qtd,
    }


def gerar_resumo_executivo(
    auditorias: list[dict],
    analise_canais: dict,
    pasta: str = "relatorios",
    nome_arquivo: str = "resumo_executivo.txt",
) -> str:
    dir_saida = Path(pasta).expanduser()
    dir_saida.mkdir(parents=True, exist_ok=True)
    destino = dir_saida / nome_arquivo
    saude = calcular_saude_ambiente(auditorias, analise_canais)

    linhas = [
        "RESUMO EXECUTIVO DE AUDITORIA WI-FI - AUDITOR-WIFI-PY",
        f"Data/Hora (UTC): {datetime.now(timezone.utc).isoformat()}",
        f"Redes avaliadas: {len(auditorias)}",
        f"Saude do ambiente: {saude['indice_saude']}/100 ({saude['classificacao_ambiente']}) | Sinal util: {saude['percentual_sinal_util']}%",
        f"Canais 5 GHz vistos: {analise_canais.get('canais_5ghz_vistos') or []}",
        f"Contagem 2.4 GHz por canal: {analise_canais.get('canais_24ghz_contagem') or {}}",
        "-" * 52,
    ]

    for item in auditorias:
        pol = item.get("politica_seguranca", {})
        diag = item.get("diagnostico_sinal", {})
        linhas.append(
            f"* {item.get('ssid')} | Cripto: {item.get('criptografia')} | "
            f"Risco: {pol.get('nivel_risco')} ({pol.get('pontuacao_seguranca')}/100) | "
            f"Sinal: {diag.get('qualidade_sinal')} ({diag.get('rssi_dbm')} dBm) | "
            f"Banda: {diag.get('banda')}"
        )

    repetidos = analise_canais.get("ssids_repetidos") or []
    if repetidos:
        linhas.append("-" * 52)
        linhas.append("SSIDS REPETIDOS / MULTIPLAS OCORRENCIAS:")
        for rep in repetidos:
            linhas.append(
                f"- {rep['ssid']}: {rep['ocorrencias']}x | canais={rep['canais']} | delta_sinal={rep['delta_sinal_dbm']} dB"
            )

    recs = analise_canais.get("recomendacoes") or []
    if recs:
        linhas.append("-" * 52)
        linhas.append("RECOMENDACOES DE CANAIS:")
        for rec in recs:
            linhas.append(f"- {rec}")

    destino.write_text("\n".join(linhas) + "\n", encoding="utf-8")
    return str(destino)


def exportar_csv_auditoria(
    auditorias: list[dict],
    pasta: str = "relatorios",
    nome_arquivo: str = "auditoria_redes.csv",
) -> str:
    dir_saida = Path(pasta).expanduser()
    dir_saida.mkdir(parents=True, exist_ok=True)
    destino = dir_saida / nome_arquivo

    campos = [
        "ssid",
        "criptografia",
        "nivel_risco",
        "pontuacao_seguranca",
        "entropia_bits",
        "qualidade_sinal",
        "rssi_dbm",
        "banda",
        "frequencia_mhz",
        "canal_estimado",
    ]

    with destino.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=campos)
        writer.writeheader()
        for item in auditorias:
            pol = item.get("politica_seguranca", {})
            analise = item.get("analise_segredo", {})
            diag = item.get("diagnostico_sinal", {})
            freq = diag.get("frequencia_mhz")
            writer.writerow({
                "ssid": item.get("ssid"),
                "criptografia": item.get("criptografia"),
                "nivel_risco": pol.get("nivel_risco"),
                "pontuacao_seguranca": pol.get("pontuacao_seguranca"),
                "entropia_bits": analise.get("entropia_bits"),
                "qualidade_sinal": diag.get("qualidade_sinal"),
                "rssi_dbm": diag.get("rssi_dbm"),
                "banda": diag.get("banda"),
                "frequencia_mhz": freq,
                "canal_estimado": estimar_canal_wifi(freq),
            })

    return str(destino)


def gerar_relatorio_markdown(
    auditorias: list[dict],
    analise_canais: dict,
    estatisticas: dict,
    anomalias: dict,
    pasta: str = "relatorios",
    nome_arquivo: str = "relatorio_tecnico.md",
) -> str:
    dir_saida = Path(pasta).expanduser()
    dir_saida.mkdir(parents=True, exist_ok=True)
    destino = dir_saida / nome_arquivo
    saude = calcular_saude_ambiente(auditorias, analise_canais)

    linhas = [
        "# Relatorio Tecnico de Auditoria Wi-Fi (`auditor-wifi-py`)",
        "",
        f"- **Gerado em (UTC):** `{datetime.now(timezone.utc).isoformat()}`",
        f"- **Redes avaliadas:** `{len(auditorias)}`",
        f"- **Saude do ambiente:** `{saude['indice_saude']}/100` (`{saude['classificacao_ambiente']}`)",
        f"- **Sinal util:** `{saude['percentual_sinal_util']}%`",
        f"- **Total de anomalias:** `{anomalias.get('total_anomalias', 0)}`",
        "",
        "## Redes Avaliadas",
        "",
        "| SSID | Cripto | Risco | Pontuacao | Sinal | RSSI (dBm) | Banda | Canal |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
    ]

    for item in auditorias:
        pol = item.get("politica_seguranca", {})
        diag = item.get("diagnostico_sinal", {})
        canal = estimar_canal_wifi(diag.get("frequencia_mhz"))
        linhas.append(
            f"| {item.get('ssid')} | {item.get('criptografia')} | {pol.get('nivel_risco')} | "
            f"{pol.get('pontuacao_seguranca')}/100 | {diag.get('qualidade_sinal')} | "
            f"{diag.get('rssi_dbm')} | {diag.get('banda')} | {canal if canal is not None else '-'} |"
        )

    linhas.extend(["", "## Estatisticas por Banda", ""])
    por_banda = estatisticas.get("por_banda") or {}
    if por_banda:
        for banda, dados in por_banda.items():
            linhas.append(
                f"- **{banda}:** qtd=`{dados['quantidade']}`, media=`{dados['rssi_medio_dbm']} dBm`, "
                f"max=`{dados['rssi_max_dbm']} dBm`, min=`{dados['rssi_min_dbm']} dBm`"
            )
    else:
        linhas.append("- Sem dados de RSSI por banda.")

    linhas.extend(["", "## Anomalias Identificadas", ""])
    achados = anomalias.get("achados") or []
    if achados:
        for a in achados:
            linhas.append(f"- **[{a.get('severidade')}] {a.get('ssid')}:** {a.get('detalhe')}")
    else:
        linhas.append("- Nenhuma anomalia relevante detectada.")

    destino.write_text("\n".join(linhas) + "\n", encoding="utf-8")
    return str(destino)
