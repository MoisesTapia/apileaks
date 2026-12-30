# SPDX-License-Identifier: Apache-2.0
# Copyright 2024-2026 Moises Tapia
#
# This file is part of APILeaks (https://github.com/MoisesTapia/apileaks),
# an API security testing tool. Licensed under the Apache License, Version
# 2.0; you may not use this file except in compliance with the License. See
# the LICENSE and NOTICE files in the project root for the full terms.

"""
Cloud API Gateway Security Audit modules.

Provides credentialed, read-only auditing of cloud API gateway configurations
(AWS API Gateway, GCP API Gateway/Cloud Endpoints, Azure API Management),
normalizing findings to the standard APILeaks Finding model under OWASP API8
(Security Misconfiguration).
"""

from modules.cloud.aws_api_gateway import AWSGatewayAuditor
from modules.cloud.azure_apim import AzureAPIMAuditor
from modules.cloud.base import CloudGatewayAuditor, GatewayFinding, GatewaySeverity
from modules.cloud.gcp_api_gateway import GCPGatewayAuditor
from modules.cloud.normalizer import GatewayFindingNormalizer
from modules.cloud.orchestrator import CloudGatewayAuditCoordinator

__all__ = [
    "CloudGatewayAuditor",
    "GatewayFinding",
    "GatewaySeverity",
    "GatewayFindingNormalizer",
    "AWSGatewayAuditor",
    "GCPGatewayAuditor",
    "AzureAPIMAuditor",
    "CloudGatewayAuditCoordinator",
]
