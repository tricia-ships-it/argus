"""Pull plain text out of an uploaded Rules of Engagement document.

Kept deliberately small and offline. Plain text and Word (.docx) are read with
the Python standard library, so they work on any Argus install with nothing
extra. PDF text is read with pypdf if it happens to be installed; if it is not,
the person is told to paste the text or upload a .docx or .txt instead. Scanned
or image-only PDFs have no text layer and cannot be read here either way.

extract_text(filename, data) returns (text, note). text is "" when nothing could
be read; note is a short human message for that case, or "" on success.
"""
import io
import re
import xml.sax.saxutils as _sax
import zipfile

MAX_BYTES = 10 * 1024 * 1024  # 10 MB, matching the stored-document cap


def _from_txt(data):
    for enc in ("utf-8", "utf-16", "latin-1"):
        try:
            return data.decode(enc)
        except (UnicodeDecodeError, LookupError):
            continue
    return data.decode("utf-8", "replace")


def _from_docx(data):
    """Read the visible text of a .docx without any third-party library. A docx
    is a zip; word/document.xml holds the body, with <w:p> paragraphs and <w:t>
    text runs."""
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        names = [n for n in ("word/document.xml",) if n in z.namelist()]
        if not names:
            return ""
        xml = z.read(names[0]).decode("utf-8", "replace")
    # paragraph and line breaks become newlines, tabs become spaces
    xml = re.sub(r"</w:p>", "\n", xml)
    xml = re.sub(r"<w:(?:br|tab)\b[^>]*/?>", " ", xml)
    # keep only the text inside <w:t> runs
    runs = re.findall(r"<w:t\b[^>]*>(.*?)</w:t>", xml, flags=re.S)
    # the runs lose their paragraph boundaries above, so rebuild from a cleaned
    # stream instead: strip every remaining tag, then unescape entities
    text = re.sub(r"<[^>]+>", "", xml)
    text = _sax.unescape(text)
    if not text.strip() and runs:
        text = "\n".join(_sax.unescape(r) for r in runs)
    # tidy excessive blank lines
    text = re.sub(r"[ \t]+\n", "\n", text)
    text = re.sub(r"\n{3,}", "\n\n", text)
    return text.strip()


def _from_pdf(data):
    try:
        import pypdf  # optional, see requirements.txt
    except ImportError:
        return None  # signals "library not available"
    try:
        reader = pypdf.PdfReader(io.BytesIO(data))
        pages = [(p.extract_text() or "") for p in reader.pages]
    except Exception:
        return ""
    return "\n".join(pages).strip()


def extract_text(filename, data):
    """Return (text, note) for an uploaded document."""
    if not data:
        return "", "The file was empty."
    if len(data) > MAX_BYTES:
        return "", "That file is larger than 10 MB. Paste the relevant text instead."
    name = (filename or "").lower()
    if name.endswith((".txt", ".text", ".md", ".log", ".csv")):
        return _from_txt(data).strip(), ""
    if name.endswith(".docx"):
        text = _from_docx(data)
        if text:
            return text, ""
        return "", "Could not read any text from that Word file. Paste the text instead."
    if name.endswith(".pdf"):
        text = _from_pdf(data)
        if text is None:
            return "", ("Reading PDFs needs the optional pypdf library, which is not installed. "
                        "Paste the text, or upload a Word (.docx) or text file instead.")
        if text:
            return text, ""
        return "", ("No text could be read from that PDF. If it is a scan or image, "
                    "paste the text instead.")
    if name.endswith(".doc"):
        return "", ("Old .doc files cannot be read here. Save it as .docx or PDF, "
                    "or paste the text instead.")
    return "", "Unsupported file type. Upload a PDF, Word (.docx) or text file, or paste the text."


if __name__ == "__main__":
    # text
    t, note = extract_text("roe.txt", b"Objective: test\nApproved by: Ada")
    assert "Objective: test" in t and note == "", (t, note)
    # docx built in-memory
    doc_xml = (
        '<?xml version="1.0"?><w:document xmlns:w="x"><w:body>'
        '<w:p><w:r><w:t>Engagement name: Demo</w:t></w:r></w:p>'
        '<w:p><w:r><w:t>Approved by: Ada Lovelace</w:t></w:r></w:p>'
        '</w:body></w:document>'
    )
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("word/document.xml", doc_xml)
    t2, note2 = extract_text("roe.docx", buf.getvalue())
    assert "Engagement name: Demo" in t2, t2
    assert "Approved by: Ada Lovelace" in t2, t2
    # unsupported
    _, n3 = extract_text("roe.rtf", b"junk")
    assert "Unsupported" in n3, n3
    # oversize
    _, n4 = extract_text("roe.txt", b"x" * (MAX_BYTES + 1))
    assert "larger than" in n4, n4
    print("roe_extract self-tests passed")
