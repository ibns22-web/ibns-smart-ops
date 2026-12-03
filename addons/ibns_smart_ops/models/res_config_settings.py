# -*- coding: utf-8 -*-
from odoo import fields, models


class ResConfigSettings(models.TransientModel):
    _inherit = 'res.config.settings'

    allow_static_fallback_key = fields.Boolean(
        string="Allow Static Fallback API Key",
        config_parameter="ibns_smart_ops.allow_static_fallback_key",
        default=False,
        help="Disabled by default. Enable only when legacy machine-to-machine static fallback keys (>= 32 chars, non-placeholder) are explicitly required."
    )
    sfa_api_key = fields.Char(
        string="SFA Integration API Key",
        config_parameter="ibns_smart_ops.sfa_api_key",
        help="System integration token for headless SFA mobile applications. Stored in system parameters (ir.config_parameter)."
    )
    sfa_api_user_id = fields.Many2one(
        'res.users',
        string="SFA Default API User",
        config_parameter="ibns_smart_ops.sfa_api_user_id",
        help="System user context used when authenticating via the integration API key."
    )
