def calcular_estatisticas_sinal(auditorias: list[dict]) -> dict:
    por_banda: dict[str, list[float]] = {}
    avaliadas_com_rssi: list[tuple[str, float, str]] = []

    for item in auditorias:
        ssid = item.get("ssid") or "Desconhecido"
        diag = item.get("diagnostico_sinal") or {}
        rssi = diag.get("rssi_dbm")
        banda = diag.get("banda") or "desconhecida"

        if isinstance(rssi, (int, float)):
            val = float(rssi)
            por_banda.setdefault(banda, []).append(val)
            avaliadas_com_rssi.append((ssid, val, banda))

    resumo_bandas: dict[str, dict] = {}
    for banda, valores in por_banda.items():
        resumo_bandas[banda] = {
            "quantidade": len(valores),
            "rssi_medio_dbm": round(sum(valores) / len(valores), 1),
            "rssi_max_dbm": max(valores),
            "rssi_min_dbm": min(valores),
        }

    melhor_sinal = None
    pior_sinal = None
    if avaliadas_com_rssi:
        melhor = max(avaliadas_com_rssi, key=lambda x: x[1])
        pior = min(avaliadas_com_rssi, key=lambda x: x[1])
        melhor_sinal = {"ssid": melhor[0], "rssi_dbm": melhor[1], "banda": melhor[2]}
        pior_sinal = {"ssid": pior[0], "rssi_dbm": pior[1], "banda": pior[2]}

    return {
        "total_com_rssi": len(avaliadas_com_rssi),
        "por_banda": resumo_bandas,
        "melhor_sinal": melhor_sinal,
        "pior_sinal": pior_sinal,
    }
