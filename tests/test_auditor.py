import hashlib
from pathlib import Path
from auditor.anomalias import detectar_anomalias_ambiente
from auditor.canais import analisar_canais_redes, estimar_canal_wifi
from auditor.comparador import comparar_com_historico, salvar_snapshot_scan
from auditor.criptografia import calcular_espaco_busca, simular_forca_bruta_local
from auditor.diagnostico import diagnosticar_sinal_rede
from auditor.estatisticas import calcular_estatisticas_sinal
from auditor.exportador import (
    calcular_saude_ambiente,
    exportar_csv_auditoria,
    gerar_relatorio_markdown,
    gerar_resumo_executivo,
)
from auditor.inventario import consolidar_inventario_redes
from auditor.laboratorio import auditar_hash_laboratorio, gerar_candidatos_pin
from auditor.politica import avaliar_politica_rede
from auditor.rede import auditar_perfil_rede
from auditor.relatorio import atualizar_consolidado, salvar_relatorio


def test_pin_numerico_calcula_espaco():
    info = calcular_espaco_busca("12345678")
    assert info["combinacoes_possiveis"] == 10**8
    assert "pin_numerico" in info["classes"]


def test_auditoria_rede_wpa2():
    res = auditar_perfil_rede("RedeLab_Casa", "WPA2", "Teste@2026#9", dry_run=False)
    assert res["criptografia"] == "WPA2"
    assert res["analise_segredo"]["classificacao"] in {"moderada", "forte"}


def test_lab_hash_encontra_pin():
    alvo = hashlib.sha256(b"0042").hexdigest()
    cands = gerar_candidatos_pin(digitos=4, limite=100)
    res = auditar_hash_laboratorio(alvo, cands)
    assert res["correspondencia_encontrada"] is True
    assert res["segredo_encontrado"] == "0042"


def test_estatisticas_anomalias_e_markdown(tmp_path):
    assert estimar_canal_wifi(2412) == 1
    assert estimar_canal_wifi(5180) == 36

    redes_atuais = [
        {"ssid": "RedeA", "bssid": "aa:bb:cc:dd:ee:01", "rssi": -60, "frequencia_mhz": 5180},
        {"ssid": "RedeB", "bssid": "aa:bb:cc:dd:ee:02", "rssi": -88, "frequencia_mhz": 2412},
    ]
    canais = analisar_canais_redes(redes_atuais)
    sim = simular_forca_bruta_local("Teste@2026#9")
    pol = avaliar_politica_rede("WPA2", sim, "Teste@2026#9", perfil="rigoroso")
    diag_a = diagnosticar_sinal_rede(redes_atuais[0])
    diag_b = diagnosticar_sinal_rede(redes_atuais[1])

    auditorias = [
        {"ssid": "RedeA", "criptografia": "WPA2", "analise_segredo": sim, "politica_seguranca": pol, "diagnostico_sinal": diag_a},
        {"ssid": "RedeB", "criptografia": "WPA2", "analise_segredo": sim, "politica_seguranca": pol, "diagnostico_sinal": diag_b},
    ]

    est = calcular_estatisticas_sinal(auditorias)
    assert est["total_com_rssi"] == 2
    assert est["melhor_sinal"]["ssid"] == "RedeA"

    anom = detectar_anomalias_ambiente(auditorias, canais)
    assert anom["total_anomalias"] >= 1

    saude = calcular_saude_ambiente(auditorias, canais)
    assert "indice_saude" in saude

    exec_path = gerar_resumo_executivo(auditorias, canais, pasta=str(tmp_path))
    csv_path = exportar_csv_auditoria(auditorias, pasta=str(tmp_path))
    md_path = gerar_relatorio_markdown(auditorias, canais, est, anom, pasta=str(tmp_path))
    assert Path(exec_path).exists()
    assert Path(csv_path).exists()
    assert Path(md_path).exists()

    snap = tmp_path / "ultimo_scan.json"
    salvar_snapshot_scan([{"ssid": "RedeA", "rssi": -70}], arquivo_historico=str(snap))
    comp = comparar_com_historico(redes_atuais, arquivo_historico=str(snap))
    inv = consolidar_inventario_redes(redes_atuais)

    out_cons = atualizar_consolidado(auditorias, pasta=str(tmp_path), inventario=inv, comparativo=comp)
    assert Path(out_cons["consolidado_txt"]).exists()
