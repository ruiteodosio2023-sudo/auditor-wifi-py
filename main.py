import argparse
import json
import sys
from auditor.anomalias import detectar_anomalias_ambiente
from auditor.canais import analisar_canais_redes
from auditor.coletor_wifi import obter_redes_tablet
from auditor.comparador import comparar_com_historico, salvar_snapshot_scan
from auditor.diagnostico import diagnosticar_sinal_rede
from auditor.estatisticas import calcular_estatisticas_sinal
from auditor.exportador import (
    calcular_saude_ambiente,
    exportar_csv_auditoria,
    gerar_relatorio_markdown,
    gerar_resumo_executivo,
    limpar_relatorios_antigos,
)
from auditor.inventario import consolidar_inventario_redes
from auditor.laboratorio import auditar_hash_laboratorio, gerar_candidatos_pin, gerar_candidatos_senha
from auditor.politica import avaliar_politica_rede, comparar_perfis_rede
from auditor.rede import auditar_perfil_rede
from auditor.relatorio import atualizar_consolidado, salvar_relatorio


def _auditoria_completa(rede: dict, cripto: str, segredo: str, dry_run: bool, perfil: str) -> dict:
    base = auditar_perfil_rede(
        ssid=rede["ssid"],
        criptografia=cripto,
        senha_ou_pin=segredo,
        dry_run=dry_run,
    )
    politica = avaliar_politica_rede(
        criptografia=base["criptografia"],
        analise_segredo=base["analise_segredo"],
        segredo_original=segredo,
        perfil=perfil,
    )
    comparativo_perfis = comparar_perfis_rede(
        criptografia=base["criptografia"],
        analise_segredo=base["analise_segredo"],
        segredo_original=segredo,
    )
    diagnostico = diagnosticar_sinal_rede(rede)
    return {
        **base,
        "politica_seguranca": politica,
        "comparativo_perfis": comparativo_perfis,
        "diagnostico_sinal": diagnostico,
    }


def _filtrar_redes(redes: list[dict], banda_alvo: str | None, sinal_alvo: str | None) -> list[dict]:
    if not banda_alvo and not sinal_alvo:
        return redes
    filtradas: list[dict] = []
    for r in redes:
        diag = diagnosticar_sinal_rede(r)
        if banda_alvo and banda_alvo.lower() not in (diag.get("banda") or "").lower():
            continue
        if sinal_alvo and sinal_alvo.lower() != (diag.get("qualidade_sinal") or "").lower():
            continue
        filtradas.append(r)
    return filtradas


def main():
    parser = argparse.ArgumentParser(
        description="Auditoria Wi-Fi defensiva: inventario, canais, comparativo, politica, diagnostico e relatorios."
    )
    sub = parser.add_subparsers(dest="acao", required=True)

    p_tab = sub.add_parser("tablet", help="Coleta redes do tablet/lista e executa auditoria completa")
    p_tab.add_argument("--redes", nargs="*", default=[], help="SSIDs de fallback caso o scan nao retorne redes")
    p_tab.add_argument("--cripto", default="WPA2", help="WEP, WPA, WPA2 ou WPA3")
    p_tab.add_argument("--segredo", default="Teste@2026#9", help="Senha ou PIN de referencia para analise")
    p_tab.add_argument("--perfil", choices=["padrao", "domestico", "rigoroso"], default="padrao", help="Perfil de politica")
    p_tab.add_argument("--banda", default=None, help="Filtra por banda (ex.: 2.4 ou 5)")
    p_tab.add_argument("--sinal", default=None, help="Filtra por sinal (excelente, boa, razoavel, fraca)")
    p_tab.add_argument("--manter-ultimos", type=int, default=10, help="Quantidade de scans recentes a manter ao salvar")
    p_tab.add_argument("--executar", action="store_true", help="Executa a auditoria local")
    p_tab.add_argument("--salvar", action="store_true", help="Salva relatorios JSON/TXT/CSV/MD, resumo executivo e snapshot")

    p_cand = sub.add_parser("lab-candidatos", help="Gera candidatos de PIN ou senha para laboratorio")
    p_cand.add_argument("--tipo", choices=["pin", "senha"], default="pin", help="Tipo de candidato")
    p_cand.add_argument("--digitos", type=int, default=4, help="Digitos do PIN (1 a 8)")
    p_cand.add_argument("--bases", nargs="*", default=[], help="Palavras base para senhas")
    p_cand.add_argument("--anos", nargs="*", default=[], help="Sufixos/anos para senhas")
    p_cand.add_argument("--limite", type=int, default=50, help="Quantidade maxima de candidatos")
    p_cand.add_argument("--salvar", action="store_true", help="Salva relatorio em relatorios/")

    p_hash = sub.add_parser("lab-hash", help="Testa candidatos gerados contra um hash SHA-256 de laboratorio")
    p_hash.add_argument("--hash-alvo", required=True, help="Hash SHA-256 (64 hex) de teste")
    p_hash.add_argument("--salt", default="", help="Salt opcional usado no hash de teste")
    p_hash.add_argument("--digitos", type=int, default=4, help="Digitos do PIN de teste (1 a 8)")
    p_hash.add_argument("--limite", type=int, default=5000, help="Limite de tentativas no laboratorio")
    p_hash.add_argument("--salvar", action="store_true", help="Salva relatorio em relatorios/")

    args = parser.parse_args()

    try:
        if args.acao == "tablet":
            coleta = obter_redes_tablet(redes_manuais=args.redes)
            redes_lista = _filtrar_redes(coleta["redes"], args.banda, args.sinal)
            inventario = consolidar_inventario_redes(redes_lista)
            comparativo = comparar_com_historico(redes_lista)
            canais = analisar_canais_redes(redes_lista)

            auditorias = [
                _auditoria_completa(
                    rede=r,
                    cripto=args.cripto,
                    segredo=args.segredo,
                    dry_run=not args.executar,
                    perfil=args.perfil,
                )
                for r in redes_lista
            ]
            saude = calcular_saude_ambiente(auditorias, canais)
            estatisticas = calcular_estatisticas_sinal(auditorias)
            anomalias = detectar_anomalias_ambiente(auditorias, canais, comparativo=comparativo)

            payload = {
                "coleta": coleta,
                "inventario": inventario,
                "comparativo": comparativo,
                "canais": canais,
                "saude_ambiente": saude,
                "estatisticas_sinal": estatisticas,
                "anomalias": anomalias,
                "auditorias": auditorias,
            }
            if args.salvar:
                payload["relatorio"] = salvar_relatorio(payload, prefixo="tablet_wifi")
                payload["consolidado"] = atualizar_consolidado(
                    auditorias,
                    inventario=inventario,
                    comparativo=comparativo,
                )
                payload["resumo_executivo"] = gerar_resumo_executivo(auditorias, canais)
                payload["exportacao_csv"] = exportar_csv_auditoria(auditorias)
                payload["relatorio_markdown"] = gerar_relatorio_markdown(auditorias, canais, estatisticas, anomalias)
                payload["snapshot_salvo"] = salvar_snapshot_scan(redes_lista)
                payload["relatorios_removidos"] = limpar_relatorios_antigos(manter_ultimos=args.manter_ultimos)
            print(json.dumps(payload, indent=2, ensure_ascii=False))

        elif args.acao == "lab-candidatos":
            itens = (
                gerar_candidatos_pin(digitos=args.digitos, limite=args.limite)
                if args.tipo == "pin"
                else gerar_candidatos_senha(bases=args.bases or None, anos=args.anos or None, limite=args.limite)
            )
            payload = {"tipo": args.tipo, "total": len(itens), "amostra": itens[:15]}
            if args.salvar:
                payload["relatorio"] = salvar_relatorio({"tipo": args.tipo, "candidatos": itens}, prefixo="candidatos")
            print(json.dumps(payload, indent=2, ensure_ascii=False))

        elif args.acao == "lab-hash":
            candidatos = gerar_candidatos_pin(digitos=args.digitos, limite=args.limite)
            resultado = auditar_hash_laboratorio(args.hash_alvo, candidatos, salt=args.salt)
            payload = {"resultado": resultado}
            if args.salvar:
                payload["relatorio"] = salvar_relatorio(payload, prefixo="lab_hash")
            print(json.dumps(payload, indent=2, ensure_ascii=False))

    except Exception as erro:
        print(f"[ERRO] {erro}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
