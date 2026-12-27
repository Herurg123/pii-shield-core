"""Generated fixtures only; smoke checks, not the complete regression suite."""
import pytest

from pii_shield import mask_text, unmask_text, mask_document, unmask_document, Vault, verify

EMAIL = "core-test@example.invalid"
SECRET = "synthetic-only-passphrase"

def test_text_roundtrip():
    source = "Синтетический пример: " + EMAIL
    r = mask_text(source)
    assert EMAIL not in r.text
    assert unmask_text(r.text, r.vault, "sequential") == (source, [])
    assert not verify(r.text)

def test_encrypted_vault_and_wrong_password(tmp_path):
    r = mask_text(EMAIL)
    p = tmp_path / "test.vault.json"
    with pytest.raises(ValueError):
        r.vault.save(p)
    assert not p.exists()
    r.vault.save(p, passphrase=SECRET)
    assert EMAIL not in p.read_text(encoding="utf-8")
    with pytest.raises(ValueError):
        Vault.load(p, passphrase="synthetic-wrong-password")
    loaded = Vault.load(p, passphrase=SECRET)
    assert unmask_text(r.text, loaded, "sequential") == (EMAIL, [])

def test_document_roundtrip(tmp_path):
    source = tmp_path / "source.txt"
    source.write_text("Синтетический пример: " + EMAIL, encoding="utf-8")
    masked = tmp_path / "masked.txt"
    vault = tmp_path / "vault.json"
    restored = tmp_path / "restored.txt"
    with pytest.raises(ValueError):
        mask_document(source, out=masked, vault_path=vault)
    assert not masked.exists() and not vault.exists()
    report = mask_document(source, out=masked, vault_path=vault, passphrase=SECRET)
    assert report.clean and EMAIL not in masked.read_text(encoding="utf-8")
    path, unknown = unmask_document(masked, vault, out=restored, passphrase=SECRET)
    assert not unknown and path.read_text(encoding="utf-8") == source.read_text(encoding="utf-8")
