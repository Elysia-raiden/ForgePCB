"""Saved schematic ownership through the actual builder, with small synthetic edge producers."""
from dataclasses import replace
import json
from pathlib import Path
import unittest
from unittest.mock import patch

from forgepcb import builder, emit, fabrication, nets, pour_evidence, project

if __package__:
    from . import test_build_binding as single
    from . import test_build_join as mixed
    from .test_emit_plan import fragment
else:
    import test_build_binding as single
    import test_build_join as mixed
    from test_emit_plan import fragment


def read(path):
    return emit.sections(path, "SCH_PAGE", saved=True)


def page(docs):
    return next(doc for doc in docs if doc[0][1]["docType"] == "SCH_PAGE")


def write(path, docs):
    path.write_bytes("".join(f"{emit.encode(h)}||{emit.encode(b) if b is not None else ''}|\n"
                             for doc in docs for h, b in doc).encode())


PATHS = ("s-z.esch2", "s-a.esch2")
LANDINGS = {"left": PATHS[0], "edge": PATHS[1]}


def explicit(plan):
    return replace(plan, pages=tuple(replace(p, path=LANDINGS[p.sheet]) for p in plan.pages))


def transfer_one(left, right):
    """Exchange one whole instance from each page, including its library device."""
    def split(docs):
        sheet = page(docs)
        attr = emit.properties(sheet)
        parent = next(key for key, a in attr.items() if "Designator" in a)
        device = attr[parent]["Device"]["value"]
        picked = next(doc for doc in docs if doc[0][1].get("uuid") == device and doc[0][1]["docType"] == "DEVICE")
        records = [(h, b) for h, b in sheet[1:] if h["id"] == parent or b.get("parentId") == parent]
        remaining = [[sheet[0], *((h, b) for h, b in sheet[1:] if (h, b) not in records)],
                     *(doc for doc in docs if doc is not picked and doc is not sheet)]
        return remaining, records, picked

    ls, moved_l, device_l = split(left)
    rs, moved_r, device_r = split(right)
    ls[0].extend(moved_r)
    rs[0].extend(moved_l)
    return [*ls, device_r], [*rs, device_l]


def mutate(root, mode):
    a, b = (root/name for name in PATHS)
    l, r = read(a), read(b)
    L, R = page(l), page(r)
    if mode == "all-members":
        l, r = [[L[0], *R[1:]], *(doc for doc in r if doc is not R)], [
               [R[0], *L[1:]], *(doc for doc in l if doc is not L)]
    elif mode == "one-member":
        l, r = transfer_one(l, r)
    elif mode == "headers":
        L[0], R[0] = R[0], L[0]
    elif mode == "whole-files":
        l, r = r, l
    elif mode == "duplicate-uuid":
        R[0][1]["uuid"] = L[0][1]["uuid"]
    elif mode == "missing-uuid":
        del L[0][1]["uuid"]
    elif mode == "new-uuid":
        L[0][1]["uuid"] = "native-other-page"
    elif mode == "same-count-wrong-uid":
        row = next(body for header, body in L if header["type"] == "ATTR" and body.get("key") == "Unique ID")
        row["value"] = "different-stable-id"
    elif mode == "same-count-wrong-channel":
        row = next(body for header, body in L if header["type"] == "ATTR" and body.get("key") == "Channel ID")
        row["value"] = "different-channel"
    elif mode == "same-count-wrong-path":
        a.unlink()
        write(root/"new-path.esch2", l)
        return
    elif mode == "rewrite":
        for sheet in (L, R):
            sheet[0][1].update(name="renamed display", client="reopened synthetic")
            sheet[1:] = reversed(sheet[1:])
        # This is a library UUID, equal to a page UUID but in a different domain.
        l.insert(0, [(dict(type="DOCHEAD", id="library-head", ticket=1),
                      dict(docType="SYMBOL", uuid=R[0][1]["uuid"]))])
        r = [*(doc for doc in r if doc is not R), R]
    else:
        raise AssertionError(mode)
    write(a, l)
    write(b, r)


class PageBindingTests(unittest.TestCase):
    def setUp(self):
        self.case = mixed.BuildJoinTests()
        self.case.setUp()
        self.addCleanup(self.case.doCleanups)

    def assert_unpublished(self, case):
        for name in ("design.json", "assembly-bom.tsv", "assembly-positions.tsv"):
            self.assertFalse((case.out/name).exists())
        self.assertFalse(list(case.out.rglob("delivery.json")))

    def assert_same_global_observations(self, case):
        root = case.out/"project"
        sch, pcb, seal = nets.decode((case.out/"nets.json").read_bytes())
        self.assertEqual(nets.check(sch, pcb)["connectivity"], "PASS")
        self.assertEqual(seal["fingerprint"], project.digest(project.snapshot(root)))
        self.assertEqual({uid: part.ref for uid, part in sch.items()}, case.ref)

    def test_generated_page_uuid_must_be_unique_before_any_pour_and_cannot_be_replaced_by_render(self):
        case = self.case
        for mode in ("duplicate", "null", "render"):
            with self.subTest(mode=mode):
                case.set_case()
                dispatch = case.generator
                writes = []

                def generator(cmd):
                    ret = dispatch(cmd)
                    if "--file" in cmd:
                        writes.append(Path(cmd[cmd.index("--file")+1]).name)
                    if "--report" in cmd and mode != "render":
                        root = Path(cmd[cmd.index("--report")+1]).parent/"raw"
                        if mode == "duplicate":
                            mutate(root, "duplicate-uuid")
                        else:
                            docs = read(root/PATHS[0])
                            page(docs)[0][1]["uuid"] = None
                            write(root/PATHS[0], docs)
                    return ret

                if mode == "render":
                    def render(doc, props, sheet):
                        doc[0][1]["uuid"] = "other-sheet-id"
                    case.plan = replace(case.plan, render_page=render)

                with patch.object(case, "generator", side_effect=generator):
                    with self.assertRaisesRegex(ValueError, "原理图页.*UUID"):
                        case.run_join(escape=None)
                self.assertEqual(writes, [])
                self.assert_unpublished(case)
                self.assertFalse((case.out/"project").exists())
                self.assertFalse((case.out/"nets.json").exists())

    def test_immediate_aborts_for_saved_members_page_identity_or_path_despite_resealed_version(self):
        case = self.case
        for i, (mode, diagnostic) in enumerate((
                ("all-members", "页归属"), ("one-member", "页归属"),
                ("whole-files", "UUID"), ("headers", "UUID"),
                ("duplicate-uuid", "UUID"), ("missing-uuid", "UUID"), ("new-uuid", "UUID"),
                ("same-count-wrong-uid", "稳定身份|Unique ID"),
                ("same-count-wrong-channel", "Channel ID"),
                ("same-count-wrong-path", "路径覆盖"))):
            with self.subTest(mode=mode):
                case.set_case(rename=i % 2 == 0)
                if i % 3 == 0 or mode == "whole-files":
                    case.plan = explicit(case.plan)
                case.after_pour = lambda pcb: mutate(pcb.parent, mode)
                with self.assertRaisesRegex(ValueError, diagnostic):
                    case.run_join(escape=None)
                self.assert_unpublished(case)
                self.assert_same_global_observations(case)

    def test_pending_preparation_rejects_wrong_page_before_returning_a_handle(self):
        case = self.case
        for mode in ("all-members", "headers", "whole-files", "duplicate-uuid"):
            with self.subTest(mode=mode):
                case.set_case(rename=True)
                case.plan = explicit(case.plan)
                case.after_pour = lambda pcb: mutate(pcb.parent, mode)
                with self.assertRaisesRegex(ValueError, "原理图交付页"):
                    case.run_join(escape=None, defer_ground=True)
                self.assert_unpublished(case)
                self.assert_same_global_observations(case)
                self.assertEqual(case.evidence_reads, 0)

    def test_late_callbacks_cannot_redefine_original_plan_or_saved_page(self):
        case = self.case
        case.set_case(rename=True)
        original = list(explicit(case.plan).pages)
        case.plan = replace(case.plan, pages=original)

        def alter_declared_landing(design, geometry):
            original[:] = [replace(plan, path=next(path for path in PATHS if path != plan.path))
                           for plan in original]
            return {}

        def alter_after_copy():
            proof = case.independent_ground()
            mutate(case.out/"project", "whole-files")
            return proof

        with self.assertRaisesRegex(ValueError, "保存焊盘的工程指纹与独立预期不符"):
            case.run_join(escape=None, wire=alter_declared_landing, ground_reader=alter_after_copy)
        self.assertEqual(case.evidence_reads, 1)
        self.assert_unpublished(case)

    def test_rewritten_pages_renumbered_parts_and_deferred_resume_still_supply_assembly(self):
        case = self.case
        for deferred in (False, True):
            with self.subTest(deferred=deferred):
                case.set_case(rename=True)
                case.plan = explicit(case.plan) if deferred else case.plan
                case.after_pour = lambda pcb: mutate(pcb.parent, "rewrite")
                if deferred:
                    pending, fill = case.prepare_late_fill()
                    before = project.snapshot(case.out/"project")
                    pinned, receipt = case.late_ground(fill)
                    case.plan = replace(case.plan, pages=())  # never read as a new expectation
                    with patch.object(emit, "verify_pages", wraps=emit.verify_pages) as check, patch.object(
                            builder, "generate") as regenerate:
                        result = pending.complete(metrology=pinned, ground_evidence=receipt)
                    check.assert_called_once()
                    regenerate.assert_not_called()
                    self.assertEqual(before, project.snapshot(case.out/"project"))
                else:
                    result = case.run_join(escape=None)
                self.assertEqual(result["ground_geometry"]["status"], "PASS")
                self.assert_same_global_observations(case)
                case.tables()
                self.assertEqual(set(fabrication.assembly(case.out, case.result())),
                                 {"assembly-bom.tsv", "assembly-positions.tsv"})

    def test_pending_saved_page_swap_after_prepare_is_drift_not_a_new_candidate(self):
        case = self.case
        case.set_case()
        pending, fill = case.prepare_late_fill()
        pinned, receipt = case.late_ground(fill)
        mutate(case.out/"project", "all-members")
        bad = project.snapshot(case.out/"project")
        with patch.object(builder, "generate") as generate:
            with self.assertRaisesRegex(ValueError, "待核候选的原始工程或网表发生变化"):
                pending.complete(metrology=pinned, ground_evidence=receipt)
        generate.assert_not_called()
        self.assert_unpublished(case)
        self.assertEqual(project.snapshot(case.out/"project"), bad)

    def test_pending_checks_actual_page_after_last_metrology_read_before_publish(self):
        case = self.case
        case.set_case()
        pending, fill = case.prepare_late_fill()
        pinned, receipt = case.late_ground(fill)
        keep = pour_evidence.keep_metrology
        publication_reads = []

        def alter_on_final_read(*args, **kwargs):
            value = keep(*args, **kwargs)
            if (list(case.out.glob("*/delivery.json")) and not publication_reads):
                publication_reads.append(True)
                mutate(case.out/"project", "headers")
            return value

        with patch.object(pour_evidence, "keep_metrology", side_effect=alter_on_final_read):
            with self.assertRaisesRegex(ValueError, "原理图交付页.*UUID"):
                pending.complete(metrology=pinned, ground_evidence=receipt)
        self.assertEqual(publication_reads, [True])
        self.assert_unpublished(case)

    def test_explicit_top_and_plain_legacy_accept_explicit_empty_page_but_refuse_its_removal_or_relabel(self):
        for legacy in (False, True):
            for mode in ("valid", "missing", "added-uuid", "wrong-path"):
                with self.subTest(legacy=legacy, mode=mode):
                    case = single.BuildBindingTests()
                    case.setUp()
                    try:
                        case.legacy_case(legacy)
                        blank = "nested/empty.esch2"
                        case.plan = replace(case.plan, pages=(*case.plan.pages, emit.Page("empty", (), blank)))
                        edge = case.generator

                        def generator(cmd):
                            ret = edge(cmd)
                            if "--report" in cmd:
                                raw = Path(cmd[cmd.index("--report")+1]).parent/"raw"
                                fragment(raw/blank, [])
                                profile = raw/"stub.eprj3"
                                doc = json.loads(profile.read_bytes())
                                doc["profile"]["sheets"].append("empty")
                                profile.write_text(emit.encode(doc), encoding="utf-8")
                            if "--file" in cmd and cmd[cmd.index("--file")+1].endswith("ground-pour.js"):
                                root = Path(cmd[cmd.index("--dir")+1])
                                if mode == "added-uuid":
                                    docs = read(root/blank)
                                    page(docs)[0][1]["uuid"] = "unproven-new-native-id"
                                    write(root/blank, docs)
                                elif mode == "wrong-path":
                                    (root/blank).rename(root/"replacement.esch2")
                                elif mode == "missing":
                                    (root/blank).unlink()
                                    profile = root/"stub.eprj3"
                                    doc = json.loads(profile.read_bytes())
                                    doc["profile"]["sheets"] = ["p"]  # current version/counts still self-consistent
                                    profile.write_text(emit.encode(doc), encoding="utf-8")
                            return ret

                        with patch.object(case, "generator", side_effect=generator):
                            if mode == "valid":
                                self.assertEqual(case.build(legacy=legacy)["ground_fills"], 1)
                                data = json.loads(case.final.read_bytes())
                                self.assertEqual("assembly" in data, not legacy)
                                root = case.out/"project"
                                self.assertEqual(emit.properties(page(read(root/blank))), {})
                            else:
                                with self.assertRaisesRegex(ValueError, "原理图交付页"):
                                    case.build(legacy=legacy)
                                self.assert_unpublished(case)
                                self.assertTrue((case.out/"nets.json").is_file())
                    finally:
                        case.doCleanups()
