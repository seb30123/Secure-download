import logging
import os
import tempfile

logger = logging.getLogger("yara_scanner")


class YaraScanner:
    def __init__(self, rules_dir: str):
        self.rules_dir = rules_dir
        self._rules = None
        self._loaded = False

    def _load(self):
        if self._loaded:
            return self._rules
        self._loaded = True

        try:
            import yara
        except ImportError:
            logger.error("yara-python non installé")
            return None

        if not os.path.isdir(self.rules_dir):
            logger.warning(f"Dossier règles introuvable: {self.rules_dir}")
            return None

        yar_files = sorted([
            f for f in os.listdir(self.rules_dir)
            if f.endswith((".yar", ".yara", ".rule"))
        ])

        if not yar_files:
            logger.warning("Aucun fichier de règles YARA trouvé")
            return None

        # Étape 1 : identifier les fichiers valides
        valid = {}
        errors = 0
        for fn in yar_files:
            path = os.path.join(self.rules_dir, fn)
            try:
                yara.compile(filepath=path)  # test rapide
                key = os.path.splitext(fn)[0].replace("-", "_").replace(".", "_")
                valid[key] = path
            except Exception:
                errors += 1

        if not valid:
            logger.warning("Aucune règle YARA valide")
            return None

        # Étape 2 : compiler toutes les règles valides en UN SEUL objet
        # (beaucoup moins de mémoire que 700+ objets séparés)
        try:
            self._rules = yara.compile(filepaths=valid)
            logger.info(
                f"YARA: {len(valid)}/{len(yar_files)} règles compilées "
                f"en un seul objet ({errors} ignorées)"
            )
        except Exception as e:
            logger.error(f"YARA compilation globale échouée: {e}")
            return None

        return self._rules

    def scan(self, path: str) -> dict:
        rules = self._load()
        if not rules:
            return {
                "infected": False,
                "matches": [],
                "warning": "Aucune règle YARA valide chargée",
            }
        try:
            matches = rules.match(path, timeout=30)
            return {
                "infected": len(matches) > 0,
                "matches": [
                    {
                        "rule": m.rule,
                        "tags": list(m.tags),
                        "meta": dict(m.meta),
                    }
                    for m in matches
                ],
            }
        except Exception as e:
            return {"infected": False, "matches": [], "error": str(e)}