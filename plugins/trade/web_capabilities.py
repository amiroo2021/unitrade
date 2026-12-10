"""Execution promises this product can make to its browser clients."""
from tradecore.web_registration import WebCapabilities

CAPABILITIES = WebCapabilities(
    bound_management=True, cross_frontend_status=True, durable_replay=True,
)
