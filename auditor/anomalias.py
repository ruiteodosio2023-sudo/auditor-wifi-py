def detectar_anomalias_ambiente(
    auditorias: list[dict],
    analise_canais: dict,
    comparativo: dict | None = None,
) -> dict:
    achados: list[dict] = []

    for item in auditorias:
        ssid = item.get("ssid") or "Desconhecido"
        cripto = (item.get("criptografia") or "").upper()
        diag = item.get("diagnostico_sinal") or {}
        pol = item.get("politica_seguranca") or {}
        rssi = diag.get("rssi_dbm")
        banda = diag.get("banda")

        if cripto in {"OPEN", "ABERTA", "NONE", "WEP"}:
            achados.append({
                "severidade": "alta",
                "tipo": "criptografia_fraca_ou_ausente",
                "ssid": ssid,
                "detalhe": f"Protocolo {cripto} representa risco elevado de interceptacao/falta de protecao.",
            })
        elif cripto == "WPA":
            achados.append({
                "severidade": "media",
                "tipo": "criptografia_legada",
                "ssid": ssid,
                "detalhe": "Protocolo WPA legado detectado; recomenda-se WPA2/WPA3.",
            })

        if isinstance(rssi, (int, float)) and rssi <= -85:
            achados.append({
                "severidade": "baixa",
                "tipo": "sinal_muito_fraco",
                "ssid": ssid,
                "detalhe": f"Sinal em {rssi} dBm ({banda}) pode gerar perda de pacotes e desconexoes.",
            })

        if pol.get("nivel_risco") == "alto":
            achados.append({
                "severidade": "alta",
                "tipo": "politica_risco_alto",
                "ssid": ssid,
                "detalhe": f"Pontuacao de politica em {pol.get('pontuacao_seguranca')}/100.",
            })

    sobrepostos = analise_canais.get("sobreposicao_24ghz") or {}
    for canal, qtd in sobrepostos.items():
        achados.append({
            "severidade": "media",
            "tipo": "canal_24ghz_sobreposto",
            "ssid": f"Canal {canal}",
            "detalhe": f"Ocupacao/desvio no canal {canal} do 2.4 GHz (contagem={qtd}).",
        })

    if comparativo:
        for var in comparativo.get("variacoes_sinal") or []:
            delta = abs(float(var.get("delta_dbm", 0.0)))
            if delta >= 15.0:
                achados.append({
                    "severidade": "media",
                    "tipo": "variacao_brusca_sinal",
                    "ssid": var.get("ssid"),
                    "detalhe": f"Variacao de {var.get('delta_dbm')} dB em relacao ao ultimo snapshot.",
                })

    contagem_sev = {"alta": 0, "media": 0, "baixa": 0}
    for a in achados:
        sev = a.get("severidade", "baixa")
        contagem_sev[sev] = contagem_sev.get(sev, 0) + 1

    return {
        "total_anomalias": len(achados),
        "por_severidade": contagem_sev,
        "achados": achados,
    }
