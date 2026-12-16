"""The case lookup of step (7e) (IDL1, HISTORY.md line 1069 "Case ids of step (7e-0) FIXED" parts (iii)-(vi)): every
test of step (7e) takes its cases from tools/ghidra/bar_expected.json through lookup(), by table and id together. For
each id asked for, exactly one case of the whole file holds that id, it stands in the named table, it carries no
`superseded_by`, and, for an id of the map of line 1069 part (iv), its `id_in_history_line_1049` is the id the map
gives; otherwise LookupError. The map is written here as line 1069 (iv) gives it and must equal the expected file's
amendment `id_map`.
    import case_lookup as CL; cases = CL.lookup(exp, CL.T_GAP, ["GP1", ...])"""
import json

T_GAP = "TABLE step (7e) Fable call (HISTORY.md line 1049 (vi))"
T_IDL = "TABLE step (7e-0) case ids (HISTORY.md line 1069 (vi))"
T_1079 = "TABLE step (7e-3) cast-difference rows (HISTORY.md line 1079 (vi))"      # CD5-CD11, GP10, GP11, RL19, RL20
T_1080 = "TABLE r92 / r93 ruling (HISTORY.md line 1080 (vi))"                      # DG1-DG7, CD12-CD15
T_1089 = "TABLE step (7e-3b) the (c17) row (HISTORY.md line 1089 (v))"             # CD16-CD18
T_1095 = "TABLE step (9-0) KF3 reach, CD19, FR8 (HISTORY.md line 1095 (vi))"      # KF3a-KF3c, CD19, FR8
T_1102 = "TABLE step (9-0) (e) A-5 at (9), earlier files, c5c, out-of-body, copy controls, FR9, FR10 (HISTORY.md line 1102 (ix))"   # A5a-A5c, EF1-EF3, CE1-CE4, OB1-OB3, CTL1-CTL3, FR9, FR10
T_1103 = "TABLE step (9-0) (e) r94 controls: A5d-A5f, EF4-EF8, FR11 (HISTORY.md line 1103 (vii))"                                    # A5d-A5f, EF4-EF8, FR11
T_1109 = "TABLE step (9-C) controls C8 / C9: CTL4-CTL6, PD1 (HISTORY.md line 1109 (vi))"                                            # CTL4-CTL6, PD1
T_1127 = "TABLE step (9-1) R2e under option (b) and the r57 packet: DR1-DR10, PK1-PK7 (HISTORY.md line 1127 (vii))"                 # DR1-DR10, PK1-PK7 (DR9 superseded by DR9')
T_1133 = "TABLE step (9-1) DR9', DR1', PK8, PK7' (HISTORY.md line 1133 (vii))"                                                       # DR9', DR1', PK8, PK7'
T_1139 = "TABLE step (9-1) the attachment built again: PK9, PK7'' (HISTORY.md line 1139 (ix))"                                         # PK9, PK7''
T_1131_OPUS ="TABLE step (9-1) Opus-derived cases of HISTORY.md line 1131 (HISTORY.md line 1133 (vi) (E3))"                         # DR1a, DR1b, DR3a, DR8b, PK2b, PK3b, PK6b, FL1-FL4 (opus-derived)
T_1146 = "TABLE step (9-1b) the text gate, the freeze, the measurement: TG1-TG6, FR12, FR13, TF1-TF10 (HISTORY.md line 1146 (xi))"  # TG1-TG6, FR12, FR13, TF1-TF10 (TG3, TF10 superseded)
T_1151 = "TABLE step (9-1b) r99: the flow kind, the gate's completeness, the scope, FR14, TF11, TF12: DR2', DR11, DR10', TG1', TG8, TG7, TG3', TG5', TG9, FR14, TF11, TF12, TF10' (HISTORY.md line 1151 (viii))"
T_1168 = "TABLE step (9-2c)-(9-2f) r100 / r101: the disposition file, the list refresh, the string-index repair, the attempts, the second measurement, the population, the characterization, the gate: DL1, LR1-LR9, SR1-SR6, LA1-LA6, TF13, TF14, CH1-CH6, TG10, TG11 (HISTORY.md line 1168 (x))"
T_1164_TG7S = "TABLE step (9-2c) TG7s, the gate's flow set held on its source (HISTORY.md line 1164 (CASE TABLE), entered with HISTORY.md line 1168 (x))"
T_1188 = "TABLE step (9-2d) r104 / r105 / r102: the conforming attempts, the marking, the table, the population, the exporter: LA7-LA9, LA5', LA6', LA10, EW1, EW2 (HISTORY.md line 1188 (ix))"  # LA5, LA6 of T_1168 superseded
T_1203 = "TABLE step (9-9) r107 / r108 / r109: the gate's mode freeze, the freeze writer, the reader's route, the export: TG4', TG12-TG20, FR12', FR15, FR16, RR1-RR8, EW3 (HISTORY.md line 1203 (ix))"  # TG4, FR12 of T_1146 superseded; EW1, EW2 of T_1188 lapsed (`lapsed_by`)
T_1386 = "TABLE step (9-10) return ruled (D1, r116-r119): DS1-DS3, RF1-RF5, RD1-RD3, BD1-BD10, CD20-CD23, VB1-VB12, RV1-RV3, HP1, SC1, FB1 (HISTORY.md line 1386 (x))"  # CD20-CD23 in bar_expected.json; the others in next_batch\expected_cases_line1386.json (VB1, VB2, VB3, VB6, VB9, FB1 superseded by line 1389)
T_1389 = "TABLE step (9-10) r120-r122 ruled: FS1-FS8, FC1-FC3, JC1-JC5, VB1, VB2, VB3, VB3b, VB6, VB6b, VB9, VB13, VB14, BC1-BC9, CD24-CD28, HR1-HR3 (HISTORY.md line 1389 (ix))"  # CD24-CD28 in bar_expected.json; the others in next_batch\expected_cases_line1389.json
T_1396 = "TABLE step (9-10) r123-r125 ruled: JC6-JC14, FS9, VB6b, VB6c, VB6d, VB14, VB15, BC1-BC13 with BC2b, BC2c, BC4b, HR3-HR5 (HISTORY.md line 1396 (viii))"  # in next_batch\expected_cases_line1396.json (15 cases superseded by line 1401 (vii)); VB6b, VB14, HR3, BC1-BC9 of T_1389 superseded
T_1401 = "TABLE step (9-10) r126-r129 ruled: VB6b-VB6f, VB14, VB15, BC3, BC4, BC4b, BC5, BC7, BC10, BC11, BC14-BC18, HR3-HR8, CD29-CD31 (HISTORY.md line 1401 (viii))"  # CD29-CD31 in bar_expected.json; the others in next_batch\expected_cases_line1401.json
T_1409 = "TABLE step (c8a) item 163: MR1-MR4, TG1, BC10b, BC11b, BC19, JC12b, FS8b (HISTORY.md line 1409 (vii))"  # in next_batch\expected_cases_line1409.json
T_1424 = "TABLE step (c4) item 165: MR5, MR6, JC12c, LD1-LD13, BD10b-BD16, CD21b (HISTORY.md line 1424 (vii))"  # in next_batch\expected_cases_line1424.json
# next_batch\expected_cases_line1432.json; LD7, LD13, BD12, BD14 of T_1424 superseded
T_1432 = ("TABLE r140 ruled: LD7b-LD7e, LD13b, LD14-LD20, BD12b, BD14b, BD14c, BD17-BD23, CD21c, "
          "LD22-LD24, BD26, BD27 (HISTORY.md line 1432 (vi))")
# next_batch\expected_cases_line1438.json; LD13b, LD22-LD24, BD26, BD27 of T_1432 superseded
T_1438 = ("TABLE r144-r146 ruled: LD13c, LD25-LD32, BD28-BD37, CD21d, CD21e "
          "(HISTORY.md line 1438 (vii))")
# next_batch\expected_cases_line1441.json; LD25, LD27, LD29, LD32, BD37 of T_1438 superseded;
# LD27b and LD36 carry pending_ruling r151
T_1441 = ("TABLE r147 and U6-U10 ruled: LD25b, LD27b, LD32b, LD33-LD36, BD38-BD42, CD21f, CD21g "
          "(HISTORY.md line 1441 (vii))")
# next_batch\expected_cases_line1451.json (title opus-derived); LD36 of T_1441 superseded
T_1451 = ("TABLE r151 ruled: LD36b, LD37-LD46, LD47, LD12b (HISTORY.md line 1451 (viii)); "
          "title opus-derived")
# next_batch\expected_cases_line1456.json; BD18b, BD18d, BD22b superseded by line 1459
T_1456 = ("TABLE step (c4) item 176: BD14d, BD18b, BD18c, BD18d, BD22b, BD23b, BD32b, BD33b, "
          "BD41b, CD21h, LD48 (HISTORY.md line 1456 (xi))")
# next_batch\expected_cases_line1459.json
T_1459 = ("TABLE r159 and r160 ruled: BD18e, BD18f, BD18g, BD18h, BD38b, BD22c, BD22d, BD22e, "
          "BD22f, LD49, LD50, LD51 (HISTORY.md line 1459 (viii))")
# next_batch\expected_cases_line1466_1469_1472.json (one file, three tables); LD52, LD55 superseded
T_1466 = ("TABLE r161 ruled: BD18i, BD35b, BD35c, BD35d, BD35e, BD14e, BD14f, BD14g, BD22g, "
          "BD22h, BD32c, LD52, LD53 (HISTORY.md line 1466 (x))")
T_1469 = "TABLE r162 ruled: BD35f, BD22i, BD22j, BD14h, LD54, LD55 (HISTORY.md line 1469 (x))"
T_1472 = "TABLE r168 and r169 ruled: BD14i, BD22k, LD56 (HISTORY.md line 1472 (vii))"
# next_batch\expected_cases_b12_line1484_1485.json (one file, three tables; NI4 not copied)
T_1484_NI = "TABLE item 164: NI1-NI9"
T_1485_NI = "TABLE item 164 (U50) ruled: NI10-NI12"
T_1485_MF = "TABLE tool-side copy r178-r181 ruled: MF3-MF6"
# next_batch\expected_cases_b13_line1492_1495.json (one file, two tables)
T_1492_NF = "TABLE the two name fields: MF7, NI13"
T_1495_201 = "TABLE item 201: MF7b, NI14, NI15"
# next_batch\expected_cases_b14_line1498.json (LD17p-a, LD17p-b, LD17s; title as cut)
T_1498_LD17 = "**(v) Case table (Opus copies it verbatim"
# next_batch\expected_cases_b15_ld17l.json (LD17L; title opus-derived)
T_1501_LD17L = "TABLE LD17L (HISTORY.md line 1501 (iv)); title opus-derived"
ID_MAP = {**{f"G{i}": f"GP{i}" for i in range(1, 10)}, "RL18": "RL18", "CD2": "CD2", "CD3": "CD3", "CD4": "CD4"}


def load(path):
    return json.load(open(path, encoding="utf-8"))


def file_id_map(exp):
    maps = [a["id_map"] for a in exp.get("amendments", []) if "id_map" in a]
    if maps != [ID_MAP]: raise LookupError("the expected file's id_map is not the map of HISTORY.md line 1069 (iv)")
    return maps[0]


def lookup(exp, table, ids):
    inv = {v: k for k, v in ID_MAP.items()}
    out = {}
    for i in ids:
        cs = [c for c in exp["cases"] if c.get("id") == i]
        if len(cs) != 1: raise LookupError(f"{i}: {len(cs)} cases of the file hold the id (IDL1)")
        c = cs[0]
        if c.get("table") != table: raise LookupError(f"{i}: in table {c.get('table')!r}, not {table!r} (IDL1)")
        if c.get("superseded_by"): raise LookupError(f"{i}: superseded by {c['superseded_by']} (IDL1)")
        if i in inv and c.get("id_in_history_line_1049") != inv[i]:
            raise LookupError(f"{i}: id_in_history_line_1049 {c.get('id_in_history_line_1049')!r}, the map gives {inv[i]!r} (IDL1)")
        out[i] = c
    return out
