"""Contrast AI SmartFix Library

Reusable SmartFix functionality for vulnerability remediation, organized into
domain-driven modules:
- domains: vulnerability, agents, scm and workflow logic
- extensions: enhanced LLM integrations (SmartFixLiteLlm, SmartFixLlmAgent)
- config: configuration and command validation
- shared: shared utilities

Import what you need from its module, for example
``from src.smartfix.extensions import SmartFixLiteLlm``. This package imports
none of its submodules: src.config imports src.smartfix.config, so pulling in the LLM
extensions here would create an import cycle through src.utils.
"""

import warnings

__version__ = "1.0.0-dev"
__author__ = "Contrast Security"
__description__ = "AI-powered vulnerability remediation library"

__all__ = ["__version__", "__author__", "__description__"]

# Suppress Pydantic field shadowing warnings from the ADK library (SequentialAgent.config_type
# shadows BaseAgent.config_type). Set here so they apply before any submodule imports ADK.
warnings.filterwarnings('ignore', message='.*config_type.*shadows.*', category=UserWarning)
warnings.filterwarnings('ignore', message='.*shadows an attribute.*', category=UserWarning)
