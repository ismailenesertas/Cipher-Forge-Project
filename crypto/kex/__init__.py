"""Anahtar dağıtım yöntemleri. load_methods() hazır olan yöntem dosyalarını yükler."""

import importlib

from . import base

# Yöntem adı -> dosya adı (crypto/kex/<dosya>.py)
MODULES = {"RSA": "rsa", "DH": "dh", "ECC": "ecc", "KYBER": "kyber"}


def load_methods():
    """Var olan yöntem dosyalarını içe aktarır ve kullanılabilir yöntem adlarını döner.

    Henüz yazılmamış bir dosya atlanır. Dosya var ama içinde hata varsa hata yükseltilir.
    """
    for module in MODULES.values():
        full_name = f"{__name__}.{module}"
        try:
            importlib.import_module(full_name)
        except ModuleNotFoundError as exc:
            if exc.name != full_name:
                raise
    return [name for name in MODULES if name in base.REGISTRY]
