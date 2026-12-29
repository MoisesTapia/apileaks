"""
APILeaks Core Module
Enterprise-grade API fuzzing and OWASP testing engine
"""

__version__ = "2.0.0"
__author__ = "APILeaks Team"

from .config import APILeakConfig, ConfigurationManager
from .engine import APILeakCore
from .logging import setup_logging

__all__ = ["APILeakCore", "ConfigurationManager", "APILeakConfig", "setup_logging"]
