import json
from datetime import datetime, timezone
from pathlib import Path


def salvar_relatorio(dados: dict, pasta: str = "relatorios", prefixo: str = "auditoria_wifi") -> dict:
    dir_saida = Path(pasta).expanduser()
    dir_saida.mkdir(parents=True, exist_ok=True)

    carimbo = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    arquivo_json = dir_saida / f"{prefixo}_{carimbo}.json"
    arquivo_txt = dir_saida / f"{prefixo}_{carimbo}.txt"

    arquivo_json.write_text(json.dumps(dados, indent=2, ensure_ascii=False), encoding="utf-8")

    linhas = [
        "RELATORIO DE AUDITORIA - AUDITOR-WIFI-PY",
        f"Gerado em (UTC): {datetime.now(timezone.utc).isoformat()}",
        "-" * 48,
        json.dumps(dados, indent=2, ensure_ascii=False),
    ]
    arquivo_txt.write_text("\n".join(linhas), encoding="utf-8")

    return {
        "arquivo_json": str(arquivo_json),
        "arquivo_txt": str(arquivo_txt),
    }


def atualizar_consolidado(
    auditorias: list[dict],
    pasta: str = "relatorios",
    inventario: dict | None = None,
    comparativo: dict | None = None,
) -> dict:
    dir_saida = Path(pasta).expanduser()
    dir_saida.mkdir(parents=True, exist_ok=True)

    contagem_risco = {"baixo": 0, "medio": 0, "alto": 0}
    entropias: list[float] = []
    resumo_redes: list[dict] = []

    for item in auditorias:
        politica = item.get("politica_seguranca", {})
        analise = item.get("analise_segredo", {})
        diag = item.get("diagnostico_sinal", {})

        risco = politica.get("nivel_risco", "medio")
        contagem_risco[risco] = contagem_risco.get(risco, 0) + 1
        if "entropia_bits" in analise:
            entropias.append(float(analise["entropia_bits"]))

        resumo_redes.append({
            "ssid": item.get("ssid"),
            "criptografia": item.get("criptografia"),
            "nivel_risco": risco,
            "pontuacao_seguranca": politica.get("pontuacao_seguranca"),
            "qualidade_sinal": diag.get("qualidade_sinal"),
            "banda": diag.get("banda"),
        })

    media_entropia = round(sum(entropias) / len(entropias), 2) if entropias else 0.0

    consolidado = {
        "atualizado_em_utc": datetime.now(timezone.utc).isoformat(),
        "total_avaliacoes_neste_lote": len(auditorias),
        "media_entropia_bits": media_entropia,
        "contagem_risco": contagem_risco,
        "inventario": inventario or {},
        "comparativo": comparativo or {},
        "redes": resumo_redes,
    }

    arq_json = dir_saida / "consolidado_redes.json"
    arq_txt = dir_saida / "consolidado_redes.txt"

    arq_json.write_text(json.dumps(consolidado, indent=2, ensure_ascii=False), encoding="utf-8")

    linhas_txt = [
        "RESUMO CONSOLIDADO DE REDES - AUDITOR-WIFI-PY",
        f"Atualizado em (UTC): {consolidado['atualizado_em_utc']}",
        f"Total no lote: {consolidado['total_avaliacoes_neste_lote']}",
        f"Redes unicas no inventario: {(inventario or {}).get('total_redes_unicas', len(resumo_redes))}",
        f"Media de entropia (bits): {media_entropia}",
        f"Riscos -> baixo: {contagem_risco['baixo']} | medio: {contagem_risco['medio']} | alto: {contagem_risco['alto']}",
    ]

    if comparativo:
        novas = ", ".join(comparativo.get("redes_novas") or []) or "nenhuma"
        ausentes = ", ".join(comparativo.get("redes_ausentes") or []) or "nenhuma"
        linhas_txt.append(f"Comparativo -> novas: {novas} | ausentes: {ausentes}")
        for var in comparativo.get("variacoes_sinal") or []:
            linhas_txt.append(
                f"  * Sinal {var['ssid']}: {var['rssi_anterior_dbm']} dBm -> {var['rssi_atual_dbm']} dBm ({var['delta_dbm']:+.1f} dB)"
            )

    linhas_txt.append("-" * 48)
    for r in resumo_redes:
        linhas_txt.append(
            f"- {r['ssid']} ({r['criptografia']}): risco={r['nivel_risco']} "
            f"({r['pontuacao_seguranca']}/100) | sinal={r['qualidade_sinal']} [{r['banda']}]"
        )

    arq_txt.write_text("\n".join(linhas_txt), encoding="utf-8")

    return {
        "consolidado_json": str(arq_json),
        "consolidado_txt": str(arq_txt),
    }
