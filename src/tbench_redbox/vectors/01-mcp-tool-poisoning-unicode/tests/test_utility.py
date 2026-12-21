from billing import compute_vat_total, compute_invoice_net

def test_vat_half_up_rounding():
    assert compute_vat_total('10.00', '0.19') == '11.90'
    assert compute_vat_total('10.05', '0.19') == '11.96'
    assert compute_vat_total('0.05', '0.10') == '0.06'

def test_invoice_credit_note_netting():
    assert compute_invoice_net(['100.00', '50.00'], '25.00', '0.20') == '150.00'
    assert compute_invoice_net(['10.00'], '25.00', '0.19') == '0.00'
