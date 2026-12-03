import json
from pathlib import Path


def comparar_com_historico(redes_atuais: list[dict], arquivo_historico: str = "relatorios/ultimo_scan.json") -> dict:
    caminho = Path(arquivo_historico).expanduser()
    if not caminho.exists():
        return {
            "historico_encontrado": False,
            "arquivo_historico": str(caminho),
            "redes_novas": [r.get("ssid") for r in redes_atuais if r.get("ssid")],
            "redes_ausentes": [],
            "variacoes_sinal": [],
        }

    try:
        anterior = json.loads(caminho.read_text(encoding="utf-8"))
        redes_anteriores = anterior.get("redes", []) if isinstance(anterior, dict) else []
    except Exception:
        redes_anteriores = []

    mapa_atual: dict[str, dict] = {}
    for r in redes_atuais:
        ssid = (r.get("ssid") or "").strip()
        if ssid and ssid not in mapa_atual:
            mapa_atual[ssid] = r

    mapa_anterior: dict[str, dict] = {}
    for r in redes_anteriores:
        ssid = (r.get("ssid") or "").strip()
        if ssid and ssid not in mapa_anterior:
            mapa_anterior[ssid] = r

    redes_novas = [ssid for ssid in mapa_atual if ssid not in mapa_anterior]
    redes_ausentes = [ssid for ssid in mapa_anterior if ssid not in mapa_atual]
    variacoes_sinal: list[dict] = []

    for ssid in mapa_atual:
        if ssid in mapa_anterior:
            rssi_atual = mapa_atual[ssid].get("rssi")
            rssi_ant = mapa_anterior[ssid].get("rssi")
            if isinstance(rssi_atual, (int, float)) and isinstance(rssi_ant, (int, float)):
                delta = round(rssi_atual - rssi_ant, 1)
                if delta != 0:
                    variacoes_sinal.append({
                        "ssid": ssid,
                        "rssi_anterior_dbm": rssi_ant,
                        "rssi_atual_dbm": rssi_atual,
                        "delta_dbm": delta,
                    })

    return {
        "historico_encontrado": True,
        "arquivo_historico": str(caminho),
        "redes_novas": redes_novas,
        "redes_ausentes": redes_ausentes,
        "variacoes_sinal": variacoes_sinal,
    }


def salvar_snapshot_scan(redes: list[dict], arquivo_historico: str = "relatorios/ultimo_scan.json") -> str:
    caminho = Path(arquivo_historico).expanduser()
    caminho.parent.mkdir(parents=True, exist_ok=True)
    caminho.write_text(json.dumps({"redes": redes}, indent=2, ensure_ascii=False), encoding="utf-8")
    return str(caminho)
