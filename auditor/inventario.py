def consolidar_inventario_redes(redes: list[dict]) -> dict:
    agrupado: dict[str, dict] = {}
    sem_identificador: list[dict] = []

    for idx, rede in enumerate(redes):
        ssid = (rede.get("ssid") or "").strip()
        bssid = (rede.get("bssid") or "").strip().lower()
        chave = f"{ssid}||{bssid}" if bssid else ssid

        if not chave:
            sem_identificador.append({**rede, "indice_original": idx})
            continue

        rssi = rede.get("rssi")
        freq = rede.get("frequencia_mhz")

        if chave not in agrupado:
            agrupado[chave] = {
                "ssid": ssid or "SSID_Desconhecido",
                "bssid": bssid or None,
                "ocorrencias": 1,
                "melhor_rssi_dbm": rssi if isinstance(rssi, (int, float)) else None,
                "pior_rssi_dbm": rssi if isinstance(rssi, (int, float)) else None,
                "frequencias_mhz": [freq] if isinstance(freq, (int, float)) else [],
                "amostra_original": {k: v for k, v in rede.items() if v is not None and v != ""},
            }
        else:
            item = agrupado[chave]
            item["ocorrencias"] += 1
            if isinstance(rssi, (int, float)):
                melhor = item["melhor_rssi_dbm"]
                pior = item["pior_rssi_dbm"]
                item["melhor_rssi_dbm"] = rssi if melhor is None else max(melhor, rssi)
                item["pior_rssi_dbm"] = rssi if pior is None else min(pior, rssi)
            if isinstance(freq, (int, float)) and freq not in item["frequencias_mhz"]:
                item["frequencias_mhz"].append(freq)

    itens_unicos = list(agrupado.values()) + sem_identificador
    return {
        "total_leituras_brutas": len(redes),
        "total_redes_unicas": len(itens_unicos),
        "redes_unicas": itens_unicos,
    }
