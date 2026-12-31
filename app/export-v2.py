# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mahdi Habibi and ORVIX contributors
import json,sys,io,openpyxl
from openpyxl.styles import Font,PatternFill
w=openpyxl.Workbook();s=w.active;s.title='اشتراک‌ها';s.sheet_view.rightToLeft=True;s.freeze_panes='B2'
s.append(['نام کاربری','وضعیت','سقف (گیگابایت)','مصرف دوره (گیگابایت)','مصرف کل (گیگابایت)','سقف اتصال','انقضا به وقت تهران'])
for row in json.load(sys.stdin):s.append(row)
for c in s[1]:c.font=Font(color='FFFFFF',bold=True);c.fill=PatternFill('solid',fgColor='1843AD');s.column_dimensions[c.column_letter].width=28
s.auto_filter.ref=s.dimensions;buf=io.BytesIO();w.save(buf);sys.stdout.buffer.write(buf.getvalue())
