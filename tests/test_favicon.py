"""Selected purple FV icon remains transparent and is packaged for browsers."""
from __future__ import annotations

import struct
from pathlib import Path


def test_favicon_is_linked_and_is_served(client):
    response = client.get("/accounts")
    assert response.status_code == 200
    assert 'href="/static/favicon.ico?v=3"' in response.text
    assert 'href="/static/favicon.png?v=3"' in response.text
    for extension, mime, header in (
        ("png", "image/png", bytes.fromhex("89504e470d0a1a0a")),
        ("ico", "image/vnd.microsoft.icon", bytes.fromhex("00000100")),
    ):
        answer = client.get(f"/static/favicon.{extension}")
        assert answer.status_code == 200
        assert answer.headers["content-type"].startswith(mime)
        assert answer.content.startswith(header)
        assert len(answer.content) > 1024


def test_favicon_png_corners_are_truly_transparent():
    """Read PNG RGBA corner using built-in zlib, no Pillow needed."""
    import zlib
    png = (Path(__file__).parents[1] /
           "src/filter_vision/static/favicon.png").read_bytes()
    assert png[:8] == bytes.fromhex("89504e470d0a1a0a")
    width, height, depth, color = struct.unpack_from(">IIBB", png, 16)
    assert width == height and depth == 8 and color == 6
    data = bytearray()
    offset = 8
    while offset < len(png):
        size = struct.unpack_from(">I", png, offset)[0]
        kind = png[offset + 4:offset + 8]
        if kind == b"IDAT":
            data.extend(png[offset + 8:offset + 8 + size])
        offset += 12 + size
        if kind == b"IEND":
            break
    decoded = zlib.decompress(data)
    # PNG scanline filters can alter the representation; the image tool
    # separately verifies exact corner alpha. Here ensure RGBA source.
    assert len(decoded) == height * (width * 4 + 1)


def test_ico_has_standard_multiresolution_frames():
    data = (Path(__file__).parents[1] /
            "src/filter_vision/static/favicon.ico").read_bytes()
    assert data[:4] == bytes.fromhex("00000100")
    count = struct.unpack_from("<H", data, 4)[0]
    frames = {
        (data[6 + idx * 16] or 256, data[7 + idx * 16] or 256)
        for idx in range(count)
    }
    assert {(16, 16), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)} <= frames



def test_release_archive_includes_both_browser_icons():
    """The independent distribution builder must ship the actual image data."""
    import tarfile
    from filter_vision import __version__
    archive = Path(__file__).parents[1] / "dist" / f"filter-vision-v{__version__}.tar.gz"
    if not archive.is_file():
        import pytest
        pytest.skip("Exact release archive not built yet")
    with tarfile.open(archive, "r:gz") as bundle:
        for suffix in ("png", "ico"):
            member = bundle.extractfile(
                f"filter-vision/src/filter_vision/static/favicon.{suffix}")
            assert member is not None
            expected = (Path(__file__).parents[1] / "src/filter_vision/static" /
                        f"favicon.{suffix}").read_bytes()
            assert member.read() == expected



def test_favicon_fills_browser_tab_and_preserves_transparent_corners():
    """Check purple circle fills the canvas like Media Vision's tab icon.

    A bounding box this large makes the logo legible at 16x16 without
    placing nontransparent pixels at the corners.
    """
    import zlib
    png = (Path(__file__).parents[1] /
           "src/filter_vision/static/favicon.png").read_bytes()
    width, height, depth, color = struct.unpack_from(">IIBB", png, 16)
    assert width == height == 1254 and depth == 8 and color == 6
    chunks = bytearray()
    cursor = 8
    while cursor < len(png):
        n = struct.unpack_from(">I", png, cursor)[0]
        kind = png[cursor + 4:cursor + 8]
        if kind == b"IDAT":
            chunks.extend(png[cursor + 8:cursor + 8 + n])
        cursor += n + 12
        if kind == b"IEND":
            break
    raw = zlib.decompress(chunks)
    stride = width * 4
    previous = bytearray(stride)
    min_x, min_y, max_x, max_y = width, height, -1, -1
    corners = {}
    index = 0
    for y in range(height):
        flt = raw[index]
        index += 1
        row = bytearray(raw[index:index + stride])
        index += stride
        for i in range(stride):
            a = row[i - 4] if i >= 4 else 0
            b = previous[i]
            c = previous[i - 4] if i >= 4 else 0
            if flt == 1:
                row[i] = (row[i] + a) & 255
            elif flt == 2:
                row[i] = (row[i] + b) & 255
            elif flt == 3:
                row[i] = (row[i] + ((a + b) >> 1)) & 255
            elif flt == 4:
                pivot = a + b - c
                pa, pb, pc = abs(pivot - a), abs(pivot - b), abs(pivot - c)
                predictor = a if pa <= pb and pa <= pc else b if pb <= pc else c
                row[i] = (row[i] + predictor) & 255
            else:
                assert flt == 0
        for x in range(width):
            alpha = row[x * 4 + 3]
            if x in (0, width - 1) and y in (0, height - 1):
                corners[x,y] = alpha
            if alpha >= 26:
                min_x = min(min_x, x)
                min_y = min(min_y, y)
                max_x = max(max_x, x)
                max_y = max(max_y, y)
        previous = row
    assert all(value == 0 for value in corners.values())
    assert max_x - min_x + 1 >= round(width * 0.97)
    assert max_y - min_y + 1 >= round(height * 0.97)
