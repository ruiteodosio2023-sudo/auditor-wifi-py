import csv
from datetime import datetime, timezone
from pathlib import Path
from auditor.canais import estimar_canal_wifi


def gerar_resumo_executivo(
    auditorias: list[dict],
    analise_canais: dict,
    pasta: str = "relatorios",
    nome_arquivo: str = "resumo_executivo.txt",
) -> str:
    dir_saida = Path(pasta).expanduser()
    dir_saida.mkdir(parents=True, exist_ok=True)
    destino = dir_saida / nome_arquivo

    linhas = [
        "RESUMO EXECUTIVO DE AUDITORIA WI-FI - AUDITOR-WIFI-PY",
        f"Data/Hora (UTC): {datetime.now(timezone.utc).isoformat()}",
        f"Redes avaliadas: {len(auditorias)}",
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
