# SPDX-License-Identifier: Apache-2.0
# Copyright 2024-2026 Moises Tapia
#
# This file is part of APILeaks (https://github.com/MoisesTapia/apileaks),
# an API security testing tool. Licensed under the Apache License, Version
# 2.0; you may not use this file except in compliance with the License. See
# the LICENSE and NOTICE files in the project root for the full terms.

"""
OWASP Testing Modules Package
Specialized testing modules for OWASP API Security Top 10
"""

from .auth_testing import AuthenticationTestingModule
from .bola_testing import BOLATestingModule
from .business_flows import BusinessFlowsTestingModule
from .function_level_auth import FunctionLevelAuthModule
from .inventory_management import InventoryManagementModule
from .parameter_pollution import ParameterPollutionModule
from .property_level_auth import PropertyLevelAuthModule
from .registry import OWASPModule, OWASPModuleRegistry
from .resource_consumption import ResourceConsumptionModule
from .security_misconfiguration import SecurityMisconfigModule
from .spec_driven_testing import SpecDrivenTestingModule
from .ssrf_testing import SSRFTestingModule
from .unsafe_consumption import UnsafeConsumptionModule

__all__ = [
    "OWASPModuleRegistry",
    "OWASPModule",
    "BOLATestingModule",
    "AuthenticationTestingModule",
    "PropertyLevelAuthModule",
    "FunctionLevelAuthModule",
    "ResourceConsumptionModule",
    "SSRFTestingModule",
    "BusinessFlowsTestingModule",
    "SecurityMisconfigModule",
    "InventoryManagementModule",
    "UnsafeConsumptionModule",
    "ParameterPollutionModule",
    "SpecDrivenTestingModule",
]
