def estimar_canal_wifi(frequencia_mhz: int | float | None) -> int | None:
    if not isinstance(frequencia_mhz, (int, float)):
        return None
    freq = int(frequencia_mhz)
    if freq == 2484:
        return 14
    if 2412 <= freq <= 2472:
        return (freq - 2407) // 5
    if 5000 <= freq <= 5895:
        return (freq - 5000) // 5
    if 5955 <= freq <= 7115:
        return (freq - 5950) // 5
    return None


def analisar_canais_redes(redes: list[dict]) -> dict:
    contagem_24: dict[int, int] = {}
    canais_5ghz: list[int] = []
    detalhes: list[dict] = []
    por_ssid: dict[str, list[dict]] = {}

    for r in redes:
        freq = r.get("frequencia_mhz")
        canal = estimar_canal_wifi(freq)
        banda = "5 GHz" if isinstance(freq, (int, float)) and freq >= 5000 else (
            "2.4 GHz" if isinstance(freq, (int, float)) and freq >= 2400 else "desconhecida"
        )
        if banda == "2.4 GHz" and canal is not None:
            contagem_24[canal] = contagem_24.get(canal, 0) + 1
        elif banda == "5 GHz" and canal is not None and canal not in canais_5ghz:
            canais_5ghz.append(canal)

        detalhes.append({
            "ssid": r.get("ssid"),
            "banda": banda,
            "canal_estimado": canal,
            "frequencia_mhz": freq,
        })

        ssid_nome = (r.get("ssid") or "").strip()
        if ssid_nome:
            por_ssid.setdefault(ssid_nome, []).append({
                "rssi": r.get("rssi"),
                "canal": canal,
                "banda": banda,
            })

    ssids_repetidos: list[dict] = []
    for nome, ocorr in por_ssid.items():
        if len(ocorr) > 1:
            sinais = [o["rssi"] for o in ocorr if isinstance(o.get("rssi"), (int, float))]
            delta_sinal = round(max(sinais) - min(sinais), 1) if len(sinais) >= 2 else 0.0
            canais_vistos = [o["canal"] for o in ocorr if o.get("canal") is not None]
            ssids_repetidos.append({
                "ssid": nome,
                "ocorrencias": len(ocorr),
                "canais": canais_vistos,
                "delta_sinal_dbm": delta_sinal,
            })

    sobrepostos_24 = {c: qtd for c, qtd in contagem_24.items() if qtd > 1 or c not in {1, 6, 11}}
    recomendacoes: list[str] = []
    if contagem_24:
        recomendacoes.append("No 2.4 GHz, priorize canais nao sobrepostos (1, 6 ou 11) com menor ocupacao.")
    if sobrepostos_24:
        recomendacoes.append("Ha sobreposicao ou uso de canais fora do padrao 1/6/11 no 2.4 GHz; avalie migrar para 5 GHz se disponivel.")
    if ssids_repetidos:
        recomendacoes.append("Ha SSIDs com multiplas ocorrencias; confirme se sao repetidores/mesh ou interferencia de canais.")

    return {
        "canais_24ghz_contagem": contagem_24,
        "sobreposicao_24ghz": sobrepostos_24,
        "canais_5ghz_vistos": sorted(canais_5ghz),
        "ssids_repetidos": ssids_repetidos,
        "recomendacoes": recomendacoes,
        "detalhes": detalhes,
    }
