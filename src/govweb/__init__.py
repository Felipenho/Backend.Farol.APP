"""API do Farol."""
from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("govweb")
except PackageNotFoundError:  # Execução a partir dos fontes, sem instalação.
    __version__ = "dev"
