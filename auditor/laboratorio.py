import hashlib
import itertools


def gerar_candidatos_pin(digitos: int = 4, limite: int = 1000) -> list[str]:
    if digitos < 1 or digitos > 8:
        raise ValueError("Quantidade de dígitos do PIN deve estar entre 1 e 8.")
    if limite <= 0:
        raise ValueError("Limite de candidatos deve ser maior que zero.")

    total = 10 ** digitos
    qtd = min(total, limite)
    return [f"{i:0{digitos}d}" for i in range(qtd)]


def gerar_candidatos_senha(bases: list[str] | None = None, anos: list[str] | None = None, limite: int = 200) -> list[str]:
    if limite <= 0:
        raise ValueError("Limite de candidatos deve ser maior que zero.")

    palavras = [b.strip() for b in (bases or ["wifi", "casa", "admin", "familia"]) if b and b.strip()]
    sufixos = [a.strip() for a in (anos or ["123", "2024", "2025", "2026", "!"]) if a and a.strip()]

    candidatos: list[str] = []
    vistos: set[str] = set()

    for p, s in itertools.product(palavras, sufixos):
        for variacao in (f"{p}{s}", f"{p.capitalize()}{s}", f"{p}_{s}"):
            if variacao not in vistos:
                vistos.add(variacao)
                candidatos.append(variacao)
                if len(candidatos) >= limite:
                    return candidatos

    return candidatos


def auditar_hash_laboratorio(hash_alvo_sha256: str, candidatos: list[str], salt: str = "") -> dict:
    alvo = (hash_alvo_sha256 or "").strip().lower()
    if len(alvo) != 64:
        raise ValueError("Informe um hash SHA-256 válido (64 caracteres hexadecimais) para teste de laboratório.")

    tentativas = 0
    encontrado = None

    for cand in candidatos:
        tentativas += 1
        digest = hashlib.sha256(f"{salt}{cand}".encode("utf-8")).hexdigest()
        if digest == alvo:
            encontrado = cand
            break

    return {
        "algoritmo": "sha256",
        "salt_utilizado": bool(salt),
        "total_candidatos_avaliados": tentativas,
        "correspondencia_encontrada": encontrado is not None,
        "segredo_encontrado": encontrado,
    }
