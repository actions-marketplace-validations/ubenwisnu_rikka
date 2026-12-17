#!/usr/bin/env bash
# ==============================================================================
# Validator repositori Rikka (ubenwisnu/rikka)
#  1. Validasi YAML frontmatter seragam pada seluruh 26 berkas kognitif Markdown.
#  2. Validasi seluruh rujukan ID kontrol WSTG-* & RIKKA-* terhadap standards/owasp-wstg-v42.json.
#  3. Validasi sintaks JSON pada schemas/*.json, standards/*.json, dan .claude-plugin/plugin.json.
#  4. Pemindaian pola kredensial/kunci rahasia generik (+ opsional .rikka-leak-patterns lokal).
#  5. Eksekusi rangkaian pengujian unit otomatis (tests/run-tests.py).
# Pemakaian: ./scripts/validate.sh
# ==============================================================================
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${REPO_ROOT}"
status=0

echo "== 1. Validasi YAML frontmatter (26 berkas kognitif) =="
files=(SKILL.md souls/*/*.md rules/*/*.md skills/*/*.md styles/*/*.md workflows/*/*.md memorys/*/*.md)
if [[ "${#files[@]}" -ne 26 ]]; then
    echo "GAGAL: jumlah berkas kognitif ${#files[@]} (seharusnya 26)"
    status=1
fi

for f in "${files[@]}"; do
    if [[ ! -f "$f" ]]; then
        echo "GAGAL (berkas tidak ditemukan): $f"
        status=1
        continue
    fi
    if [[ "$(head -n 1 "$f")" != "---" ]]; then
        echo "GAGAL (tanpa frontmatter): $f"
        status=1
        continue
    fi
    header="$(awk 'NR==1{next} /^---$/{exit} {print}' "$f")"
    for key in name description layer agent version last_updated; do
        if ! grep -qE "^${key}:" <<<"$header"; then
            echo "GAGAL (kunci '${key}' hilang): $f"
            status=1
        fi
    done
done
echo "Diperiksa: ${#files[@]} berkas Markdown."

echo "== 2. Pemindaian pola rahasia & kebocoran generik =="
generic_secret_regex='(-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{25,}|github_pat_[A-Za-z0-9_]{25,}|sk-(proj|ant|live)-[A-Za-z0-9_\-]{20,}|xox[baprs]-[A-Za-z0-9\-]{16,})'
if grep -rnE "${generic_secret_regex}" \
    --include='*.md' --include='*.json' --include='*.sh' --include='*.yml' --include='*.svg' \
    --exclude-dir='.git' --exclude-dir='node_modules' --exclude-dir='.wrangler' --exclude-dir='dist' --exclude='validate.sh' . ; then
    echo "GAGAL: terdeteksi pola kunci rahasia/token pada berkas di atas."
    status=1
else
    echo "Bersih: tidak ditemukan pola kredensial/token."
fi

# Opsional: pola tambahan lokal yang TIDAK dilacak Git (.rikka-leak-patterns atau env CI)
if [[ -f ".rikka-leak-patterns" ]]; then
    custom_regex="$(grep -vE '^\s*(#|$)' .rikka-leak-patterns | paste -sd'|' -)"
    if [[ -n "${custom_regex}" ]]; then
        if grep -rniE "${custom_regex}" --exclude-dir='.git' --exclude='.rikka-leak-patterns' . ; then
            echo "GAGAL: terdeteksi pola pada .rikka-leak-patterns."
            status=1
        fi
    fi
fi

if [[ -n "${RIKKA_CUSTOM_LEAK_REGEX:-}" ]]; then
    if grep -rniE "${RIKKA_CUSTOM_LEAK_REGEX}" --exclude-dir='.git' . ; then
        echo "GAGAL: terdeteksi pola pada RIKKA_CUSTOM_LEAK_REGEX."
        status=1
    fi
fi

echo "== 3. Rangkaian uji otomatis (WSTG v4.2, JSON Schema, Path Guard, Redaksi & AML.T0051) =="
if ! python3 "${REPO_ROOT}/tests/run-tests.py"; then
    status=1
fi

[[ $status -eq 0 ]] && echo "SEMUA PEMERIKSAAN LULUS" || echo "ADA PEMERIKSAAN GAGAL"
exit $status
