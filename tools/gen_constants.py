"""Regenerate the generated regions of crates/tpmkit/src/constants.rs from crates/tpmkit/tests/data/constants-01.59.csv.

    python tools/gen_constants.py            # rewrite the regions in place
    python tools/gen_constants.py --check    # exit 1 if the file differs from what the CSV generates

Run it from anywhere; paths are relative to this file. The CSV (name,value,table,clause) holds the rows read from the
Rev 01.59 Part 2 PDF and errata 1.8; this script only turns rows into Rust. It writes nothing outside the lines between
`// @generated begin <region>` and `// @generated end <region>` in constants.rs, then passes the whole file through
rustfmt (stdin to stdout, so the repository's rustfmt settings decide the line breaks). Standard library only.

Value cells: plain hex (`0x0144`), a decimal (`138`, `-3`), `BASE + n = 0x..` (the text after `=` is the value; the
test suite re-checks the sum), or `CC_VEND+0x..` (a vendor-command offset from `TPM_CC_VEND`, 0x2000_0000).
"""

from __future__ import annotations

import csv
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CSV_PATH = ROOT / "crates/tpmkit/tests/data/constants-01.59.csv"
RS_PATH = ROOT / "crates/tpmkit/src/constants.rs"

# table -> (Rust type, raw type, Debug hex width in bits, identifier prefix to strip, doc line), in output order.
TYPES = {
    "TPM_ALG_ID": ("Alg", "u16", 16, "TPM_ALG_", "A `TPM_ALG_ID` algorithm identifier (Part 2 6.3, Table 9)."),
    "TPM_ECC_CURVE": (
        "EccCurve",
        "u16",
        16,
        "TPM_ECC_",
        "A `TPM_ECC_CURVE` elliptic curve identifier (Part 2 6.4, Table 10).",
    ),
    "TPM_CC": ("CommandCode", "u32", 32, "TPM_CC_", "A `TPM_CC` command code (Part 2 6.5, Table 12)."),
    "TPM_CAP": (
        "Capability",
        "u32",
        32,
        "TPM_CAP_",
        "A `TPM_CAP` capability category for `TPM2_GetCapability` (Part 2 6.12, Table 22).",
    ),
    "TPM_PT": (
        "Property",
        "u32",
        32,
        "TPM_PT_",
        "A `TPM_PT` property tag, the selector of the TPM-properties capability (Part 2 6.13, Table 23).",
    ),
    "TPM_PT_PCR": (
        "PcrProperty",
        "u32",
        32,
        "TPM_PT_PCR_",
        "A `TPM_PT_PCR` PCR property tag (Part 2 6.13, Table 23): a separate number space from [`Property`], "
        "with plain values below 0x100.",
    ),
    "TPM_CLOCK_ADJUST": (
        "ClockAdjust",
        "i8",
        8,
        "TPM_CLOCK_",
        "A `TPM_CLOCK_ADJUST` clock-rate step for `TPM2_ClockRateAdjust` (Part 2 6.7, Table 17): a signed byte.",
    ),
    "TPM_EO": (
        "EaOperand",
        "u16",
        16,
        "TPM_EO_",
        "A `TPM_EO` arithmetic operand of the extended-authorization commands (Part 2 6.8, Table 18).",
    ),
    "TPM_ST": ("StructureTag", "u16", 16, "TPM_ST_", "A `TPM_ST` structure tag (Part 2 6.9, Table 19)."),
    "TPM_SU": (
        "StartupType",
        "u16",
        16,
        "TPM_SU_",
        "A `TPM_SU` startup type for `TPM2_Startup` and `TPM2_Shutdown` (Part 2 6.10, Table 20).",
    ),
    "TPM_SE": (
        "SessionType",
        "u8",
        8,
        "TPM_SE_",
        "A `TPM_SE` session type for `TPM2_StartAuthSession` (Part 2 6.11, Table 21).",
    ),
    "TPM_PS": (
        "PlatformSpecific",
        "u32",
        32,
        "TPM_PS_",
        "A `TPM_PS` platform-specific value, reported as `TPM_PT_PS_FAMILY_INDICATOR` (Part 2 6.15, Table 25).",
    ),
    "TPM_HT": (
        "HandleType",
        "u8",
        8,
        "TPM_HT_",
        "A `TPM_HT` handle type, the most significant octet of a handle (Part 2 7.2, Table 27).",
    ),
    "TPM_RH": (
        "PermanentHandle",
        "u32",
        32,
        "TPM_RH_",
        "A `TPM_RH` permanent handle or `TPM_RS_PW` (Part 2 7.4, Table 28): a whole 32-bit handle value.",
    ),
    "TPM_RC_ADD": (
        "ResponseModifier",
        "u32",
        32,
        "TPM_RC_",
        "A `TPM_RC` additive modifier from the last block of Part 2 Table 16 (`TPM_RC_P`, `TPM_RC_1`, ...): "
        "the amount added to an error number to say which handle, session or parameter it is about. "
        "These are not response codes; see [`ResponseCode`].",
    ),
}

CLASS_KINDS = {
    "A": "ASYMMETRIC",
    "S": "SYMMETRIC",
    "H": "HASH",
    "X": "SIGNING",
    "N": "ANONYMOUS_SIGNING",
    "E": "ENCRYPTION",
    "M": "METHOD",
    "O": "OBJECT",
}


def snake(s: str) -> str:
    s = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", s)
    s = re.sub(r"(?<=[A-Z])(?=[A-Z][a-z])", "_", s)
    return s.upper()


def ident(name: str, prefix: str) -> str:
    if name.startswith(prefix):
        i = snake(name[len(prefix) :])
    elif name.startswith("TPM_"):
        i = snake(name[len("TPM_") :])  # TPM_RS_PW
    else:
        i = name  # RC_VER1
    return "N" + i if i[0].isdigit() else i


def number(cell: str) -> int:
    if "=" in cell:
        cell = cell.split("=")[1].strip()
    m = re.fullmatch(r"CC_VEND\+(0x[0-9A-Fa-f]+)", cell)
    if m:
        return 0x2000_0000 + int(m.group(1), 16)
    if re.fullmatch(r"0[xX][0-9A-Fa-f]+", cell):
        return int(cell, 16)
    if re.fullmatch(r"-?[0-9]+", cell):
        return int(cell, 10)
    raise ValueError(f"value cell {cell!r}")


def literal(v: int, raw: str, bits: int) -> str:
    if raw.startswith("i"):
        return str(v)
    digits = f"{v:0{bits // 4}X}"
    assert len(digits) == bits // 4, (v, raw)
    return "0x" + "_".join(digits[i : i + 4] for i in range(0, len(digits), 4)) if len(digits) > 4 else "0x" + digits


def load() -> dict[str, list[tuple[str, str, str]]]:
    tables: dict[str, list[tuple[str, str, str]]] = {}
    with open(CSV_PATH, encoding="utf-8", newline="") as f:
        for r in csv.DictReader(f):
            tables.setdefault(r["table"], []).append((r["name"], r["value"], r["clause"]))
    return tables


def region_types(tables) -> str:
    out = []
    for table, (ty, raw, bits, prefix, doc) in TYPES.items():
        out.append(
            f"code_type! {{\n    /// {doc}\n    ///\n    /// Every value is representable; a value not in the "
            f"Rev 01.59 table is carried as data.\n    {ty}({raw}), {bits};"
        )
        seen = {}
        for name, value, _ in tables[table]:
            i = ident(name, prefix)
            assert i not in seen, (table, i, name)
            seen[i] = name
            out.append(f'    {i} = {literal(number(value), raw, bits)} => "{name}",')
        out.append("}\n")
    return "\n".join(out)


def region_classes(tables) -> str:
    out = []
    for name, cell, _ in tables["TPM_ALG_ID.class"]:
        m = re.fullmatch(r"type=([A-Z ]*);dep=([A-Z]*);C=([A-Z]*)", cell)
        assert m, cell
        letters = m.group(1).split()
        kinds = "AlgKinds(" + (" | ".join(f"AlgKinds::{CLASS_KINDS[k]}.0" for k in letters) or "0") + ")"
        dep = {"": "None", "RSA": "Some(AlgDependency::Rsa)", "ECC": "Some(AlgDependency::Ecc)"}[m.group(2)]
        status = {
            "": "None",
            "A": "Some(AlgStatus::Assigned)",
            "S": "Some(AlgStatus::Standard)",
            "L": "Some(AlgStatus::Legacy)",
        }[m.group(3)]
        out.append(
            f"    (Alg::{ident(name, 'TPM_ALG_')}, AlgClass {{ kinds: {kinds}, dependency: {dep}, status: {status} }}),"
        )
    return "\n".join(out)


def region_response_codes(tables) -> str:
    out = ["impl ResponseCode {"]
    seen = {}
    rows = []
    for name, value, _ in tables["TPM_RC"]:
        i = ident(name, "TPM_RC_")
        assert i not in seen, i
        seen[i] = name
        out.append(f'    #[doc = "`{name}`"]\n    pub const {i}: Self = Self({literal(number(value), "u32", 32)});')
        rows.append(f'(Self::{i}, "{name}")')
    out.append(
        "\n    /// Every row of Part 2 Table 16 above its additive-modifier block, in table order: the base values "
        "`RC_VER1`, `RC_FMT1`, `RC_WARN` and the bound `RC_MAX_FM0` included. [`name`](ResponseCode::name) skips "
        "the rows that do not start with `TPM_RC_`."
    )
    out.append("    pub const ALL: &'static [(Self, &'static str)] = &[" + ", ".join(rows) + "];")
    out.append("}")
    return "\n".join(out)


def region_spec(tables) -> str:
    out = [
        "/// Specification version values (Part 2 6.1, Table 6) and `TPM_GENERATED_VALUE` (6.2, Table 7), as the table prints them.",
        "pub mod spec {",
    ]
    for table, prefix in (("TPM_SPEC", "TPM_SPEC_"), ("TPM_GENERATED", "TPM_")):
        for name, value, _ in tables[table]:
            v = number(value)
            lit = literal(v, "u32", 32) if value.lower().startswith("0x") else str(v)
            out.append(f'    #[doc = "`{name}`"]\n    pub const {ident(name, prefix)}: u32 = {lit};')
    out.append("}")
    return "\n".join(out)


REGIONS = {
    "types": region_types,
    "classes": region_classes,
    "response_codes": region_response_codes,
    "spec": region_spec,
}


def substitute(src: str, tables) -> str:
    for region, fn in REGIONS.items():
        begin, end = f"// @generated begin {region}\n", f"// @generated end {region}\n"
        b, e = src.index(begin), src.index(end)
        assert src.count(begin) == 1 and b < e, region
        src = src[: b + len(begin)] + fn(tables) + "\n" + src[e:]
    return src


def rustfmt(src: str) -> str:
    done = subprocess.run(
        ["rustfmt", "--edition", "2024", "--config-path", str(ROOT)],
        input=src,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    return done.stdout


def main() -> int:
    tables = load()
    current = RS_PATH.read_text(encoding="utf-8").replace("\r\n", "\n")
    new = rustfmt(substitute(current, tables)).replace("\r\n", "\n")
    if "--check" in sys.argv:
        if new != current:
            print("constants.rs is out of date: run python tools/gen_constants.py", file=sys.stderr)
            return 1
        print("constants.rs matches the CSV")
        return 0
    RS_PATH.write_text(new, encoding="utf-8", newline="\n")
    print(f"wrote {RS_PATH.relative_to(ROOT)}: {sum(len(v) for v in tables.values())} CSV rows")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
