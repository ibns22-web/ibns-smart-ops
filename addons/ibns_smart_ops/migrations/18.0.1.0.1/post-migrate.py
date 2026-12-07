# -*- coding: utf-8 -*-
from odoo import api, SUPERUSER_ID


def migrate(cr, version):
    """Downgrade user_sfa_api_service from group_sfa_manager to least-privilege group_sfa_api_service."""
    if not version:
        return

    env = api.Environment(cr, SUPERUSER_ID, {})
    service_user = env.ref('ibns_smart_ops.user_sfa_api_service', raise_if_not_found=False)
    api_group = env.ref('ibns_smart_ops.group_sfa_api_service', raise_if_not_found=False)
    if not service_user or not api_group:
        return

    groups_to_remove = [
        env.ref(xmlid, raise_if_not_found=False)
        for xmlid in (
            'ibns_smart_ops.group_sfa_manager',
            'stock.group_stock_user',
            'account.group_account_invoice',
            'base.group_partner_manager',
        )
    ]
    commands = [(3, grp.id) for grp in groups_to_remove if grp]
    commands.append((4, api_group.id))
    service_user.sudo().write({'groups_id': commands})
