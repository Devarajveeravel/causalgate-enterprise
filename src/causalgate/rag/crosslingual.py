"""Offline cross-lingual query bridging for an English knowledge base.

The default embedder is a hashing embedder (no model download), so a question in Spanish shares no tokens with the
English policy that answers it. This module maps a fixed customer-support glossary (Spanish, French, German,
Italian, Portuguese, Dutch) to English terms and retrieves with the English rendering. It is a deterministic
stopgap, not translation: phrasing outside the glossary is not bridged. Deployments with multilingual users should
use a multilingual embedding model (``CG_EMBEDDER=fastembed`` with a multilingual model) instead.

Security: bridging only rewrites the retrieval query. The access-control predicate is applied in SQL to every
retrieval path, so a translated query cannot reach a document the principal could not read in English.

Bias note: the glossary was written from general support vocabulary by the author of the held-out sets, who knew
which languages heldout-v2 uses; see docs/BENCHMARK_REPORT.md.
"""

from __future__ import annotations

import re
import unicodedata

# English concept -> surface forms (es, fr, de, it, pt, nl). Forms are folded (lower case, no accents).
GLOSSARY: dict[str, tuple[str, ...]] = {
    "refund": ("reembolso", "reembolsar", "remboursement", "rembourser", "rembourse", "ruckerstattung", "erstattung",
               "erstatten", "rimborso", "rimborsare", "terugbetaling", "terugbetalen", "devolucao do dinheiro"),
    "damaged": ("danado", "danada", "endommage", "abime", "beschadigt", "beschadigte", "danneggiato", "danificado",
                "kapot"),
    "item": ("articulo", "article", "artikel", "articolo", "artigo", "producto", "produit", "produkt", "prodotto",
             "produto"),
    "days": ("dias", "jours", "tage", "tagen", "giorni", "dagen"),
    "how long": ("cuanto tiempo", "combien de temps", "wie lange", "quanto tempo", "hoe lang"),
    "how many days": ("cuantos dias", "quanti giorni", "quantos dias", "wie viele tage", "combien de jours",
                      "hoeveel dagen"),
    "delivery shipping": ("entrega", "envio", "livraison", "expedition", "lieferung", "versand", "zustellung",
                          "consegna", "spedizione", "levering", "verzending", "bezorging"),
    "standard": ("estandar", "standard", "normal", "standaard", "padrao"),
    "express": ("expres", "expreso", "express", "expresso", "expressa", "espresso", "espressa", "expresse", "spoed"),
    "arrive": ("llega", "llegar", "arrive", "arriver", "ankommen", "arriva", "arrivare", "chega", "chegar", "demora",
               "aankomen", "prend", "dauert", "duurt", "tarda"),
    "gift card": ("tarjeta regalo", "tarjeta de regalo", "carte cadeau", "carte-cadeau", "geschenkkarte",
                  "geschenkkarten", "gutschein", "carta regalo", "buono regalo", "cartao presente", "vale presente",
                  "cadeaubon", "cadeaukaart"),
    "expire": ("caducan", "caduca", "vencen", "expirent", "expire", "verfallen", "verfallt", "ablaufen", "scadono",
               "scade", "expiram", "expira", "verlopen", "verloopt"),
    "exchanged cash": ("efectivo", "especes", "argent liquide", "bargeld", "contanti", "dinheiro", "contant geld",
                       "contant"),
    "exchange": ("cambiar", "canjear", "echanger", "umtauschen", "eintauschen", "scambiare", "convertire", "trocar",
                 "inwisselen", "ingewisseld", "ruilen"),
    "password reset": ("contrasena", "mot de passe", "passwort", "senha", "wachtwoord", "restablecer",
                       "reinitialiser", "zurucksetzen", "reimpostare", "redefinir", "resetten"),
    "warranty cover": ("garantia", "garantie", "garanzia", "cubre", "couvre", "deckt", "copre", "cobre", "dekt"),
    "tracking number": ("numero de seguimiento", "numero de suivi", "sendungsnummer", "trackingnummer",
                        "numero di tracciamento", "numero de rastreamento", "codigo de rastreio", "volgnummer"),
    "digital downloads": ("descargas digitales", "telechargements", "digitale downloads", "download digitali",
                          "downloads digitais"),
    "supervisor approval": ("supervisor", "superviseur", "vorgesetzter", "supervisore", "aprobacion", "approbation",
                            "genehmigung", "approvazione", "aprovacao", "goedkeuring"),
    "business days": ("dias habiles", "jours ouvrables", "werktage", "giorni lavorativi", "dias uteis", "werkdagen"),
    "order": ("pedido", "commande", "bestellung", "ordine", "bestelling"),
    "return": ("devolucion", "devolver", "retour", "retourner", "rucksendung", "zuruckgeben", "reso", "restituire",
               "devolucao", "terugsturen"),
}  # fmt: skip

_FUNCTION_WORDS = frozenset(
    "el la los las una del que por para es son se mi pour les des une est sont avec mon ma der das ein eine ist "
    "sind mit fur mein il lo gli di sono mio os um uma com sao meu het een van voor zijn mijn kan worden tengo "
    "puedo pueden peut sie ich kann ho posso tenho posso nao".split()
)
_ENGLISH_WORDS = frozenset(
    "the is are what how can do does when where which who why an of to for my you it and or on with should will be "
    "was were have has i me get".split()
)
_TOKEN = re.compile(r"[a-z0-9]+")


def _fold(text: str) -> str:
    text = unicodedata.normalize("NFKD", text)
    return "".join(c for c in text if not unicodedata.combining(c)).lower().replace("ß", "ss")


_PHRASES = sorted(((form, en) for en, forms in GLOSSARY.items() for form in forms), key=lambda x: -len(x[0]))


def bridge(query: str) -> tuple[str, dict[str, object]] | None:
    """Return (English retrieval query, details) for a non-English support question, or None."""
    folded = _fold(query)
    tokens = _TOKEN.findall(folded)
    if not tokens:
        return None
    foreign = sum(t in _FUNCTION_WORDS for t in tokens)
    english = sum(t in _ENGLISH_WORDS for t in tokens)
    text = f" {' '.join(tokens)} "
    terms: list[str] = []
    matched: list[str] = []
    for form, en in _PHRASES:
        needle = f" {form.replace('-', ' ')} "
        if needle in text:
            terms.append(en)
            matched.append(form)
            text = text.replace(needle, " ")
    # Bridge only text that reads as another language: foreign function words outnumber English ones, or a
    # short phrase with no English function word matches two or more glossary terms.
    if not matched or not (foreign > english or (english == 0 and len(matched) >= 2)):
        return None
    numbers = [t for t in tokens if t.isdigit()]
    rendered = " ".join(dict.fromkeys(" ".join([*terms, *numbers]).split()))
    return rendered, {
        "matched": matched,
        "english_query": rendered,
        "method": "support glossary (es/fr/de/it/pt/nl)",
    }
