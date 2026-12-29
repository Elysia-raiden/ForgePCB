"""Independent software contract for the private, local RC reference card."""

from dataclasses import replace
from hashlib import sha256
import math
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock, patch

from forgepcb._rc_reference import current, holder, rc_measure as rc, reference_view as view


RUN = "a21c" * 8
OTHER_RUN = "c13a" * 8
ORIGIN = b"synthetic RC experiment: board-17/page-2"
ORIGIN_SHA = sha256(ORIGIN).hexdigest()
TAU = 0.001
FC = 1 / (2 * math.pi * TAU)
RISE = 0.006 * TAU
NAMES = ("step_input_50", "step_output_63_2", "step_output_90", "step_output_99")
LEVELS = (0.5, 1 - math.exp(-1), 0.9, 0.99)
LOCAL_REF = {
    "retained_revision": "revision-3",
    "board_label": "board-17",
    "page_label": "page-2",
    "retained_source_sha256": ORIGIN_SHA,
    "experiment_run": RUN,
}


def _source(role, rows):
    encoded = "\n".join("\t".join(format(v, ".17g") for v in row) for row in rows).encode("ascii")
    return rc.Source(f"{RUN}/{role}/result.tsv", sha256(encoded).hexdigest())


def _experiment(*, step_height=1):
    # Transfer solved via polar form; step solved by averaging delayed ideal
    # responses across a linear ramp, rather than calling product math helpers.
    ac_rows = []
    for index in range(39):
        ratio = 0.38 * 1.052**index
        gain = 1 / math.sqrt(1 + ratio**2)
        lag = -math.atan(ratio)
        ac_rows.append((FC * ratio, gain * math.cos(lag), gain * math.sin(lag)))
    step_rows = [(0.0, 0.0, 0.0)]
    for t in (0.002 * TAU, 0.004 * TAU, *(i * TAU / 40 for i in range(1, 221))):
        hi = min(t, RISE)
        integrated = hi - TAU * (math.exp((hi - t) / TAU) - math.exp(-t / TAU))
        step_rows.append((t, step_height * hi / RISE, step_height * integrated / RISE))
    ac_rows, step_rows = tuple(ac_rows), tuple(step_rows)
    stimulus = rc.IdealRC(2000, 0.5e-6, 0, "open")
    ac = rc.ACCapture(_source("ac", ac_rows), ac_rows)
    step = rc.StepCapture(_source("step", step_rows), step_rows)
    aw = rc.ACWindow(ac_rows[0][0], ac_rows[-1][0], 1.06)
    sw = rc.StepWindow(step_rows[-1][0], TAU / 40, 0, RISE, step_height)
    return stimulus, ac, aw, step, sw


def _measure(fixture):
    stimulus, ac, aw, step, sw = fixture
    return rc.measure(stimulus, ac=ac, ac_window=aw, step=step, step_window=sw)


class ReferenceCardTests(TestCase):
    def setUp(self):
        self.fixture = _experiment()
        self.result = _measure(self.fixture)
        self.reading = current.Reading("revision-3", "board-17", "page-2", ORIGIN_SHA, RUN, self.result)
        self.selected = view.Selection("revision-3", "board-17", "page-2", ORIGIN_SHA, RUN, view.Phase.NOMINAL)

    def _project(self, *, reading=None, selected=None):
        return view.project(self.reading if reading is None else reading,
                            selected=self.selected if selected is None else selected)

    def test_five_ordered_brackets_contain_crossings_and_preserve_exact_input_rows(self):
        self.assertEqual(self.result.status, "MEASURED")
        card = self._project()
        self.assertIsNotNone(card)
        self.assertEqual(list(card["measurements"]), ["ac", "step"])
        self.assertEqual(card["local_reference"], LOCAL_REF)
        _, ac, _, step, _ = self.fixture
        ac_section, step_section = (card["measurements"][role] for role in ("ac", "step"))
        self.assertEqual(ac_section["retained_samples_sha256"], ac.source.sha256)
        self.assertEqual(step_section["retained_samples_sha256"], step.source.sha256)
        ab, sb = ac_section["brackets"], step_section["brackets"]
        self.assertEqual([item["name"] for item in ab], ["ac_minus_3db"])
        self.assertEqual([item["name"] for item in sb], list(NAMES))
        gain = lambda channels: math.hypot(channels["transfer_real"], channels["transfer_imag"])
        self.assertAlmostEqual(ab[0]["threshold"], math.sqrt(0.5))
        self.assertGreater(gain(ab[0]["lower"]["channels"]), ab[0]["threshold"])
        self.assertLessEqual(gain(ab[0]["upper"]["channels"]), ab[0]["threshold"])
        self.assertLess(ab[0]["lower"]["coordinate"], FC)
        self.assertLessEqual(FC, ab[0]["upper"]["coordinate"])

        # After the ramp the falling error is an exponential of (t - RISE/2),
        # multiplied by sinh(RISE/(2*TAU)) / (RISE/(2*TAU)).
        x = RISE / (2 * TAU)
        crossing_time = (RISE / 2,) + tuple(
            RISE / 2 + TAU * math.log(math.sinh(x) / (x * (1 - level))) for level in LEVELS[1:]
        )
        previous_time = -1
        for item, level, target in zip(sb, LEVELS, crossing_time):
            channel = "source_voltage" if item["name"] == NAMES[0] else "output_voltage"
            self.assertEqual(item["observed_channel"], channel)
            self.assertAlmostEqual(item["threshold"], level)
            self.assertLess(item["lower"]["channels"][channel], level)
            self.assertLessEqual(level, item["upper"]["channels"][channel])
            self.assertLess(item["lower"]["coordinate"], target)
            self.assertLessEqual(target, item["upper"]["coordinate"])
            self.assertLess(previous_time, item["lower"]["coordinate"])
            previous_time = item["upper"]["coordinate"]

        for brackets, capture, names, units in (
            (ab, ac, ("transfer_real", "transfer_imag"), ("Hz", "V/V")),
            (sb, step, ("source_voltage", "output_voltage"), ("s", "V")),
        ):
            for item in brackets:
                self.assertEqual((item["axis_unit"], item["ordinate_unit"]), units)
                lo, hi = item["lower"], item["upper"]
                self.assertEqual(hi["row_index"], lo["row_index"] + 1)
                for endpoint in (lo, hi):
                    axis, a, b = capture.points[endpoint["row_index"]]
                    self.assertEqual(endpoint, {"row_index": endpoint["row_index"], "coordinate": axis,
                                                "channels": dict(zip(names, (a, b)))})

    def test_only_closed_reference_shape_in_every_phase_no_receipt_or_authority(self):
        for phase, label in (
            (view.Phase.NOMINAL, "NOMINAL_REFERENCE"), (view.Phase.WHAT_IF, "WHAT_IF_ONLY"),
            (view.Phase.RESTORE, "RESTORED_REFERENCE"),
        ):
            with self.subTest(phase=phase):
                card = self._project(selected=replace(self.selected, phase=phase))
                self.assertIsNotNone(card)
                self.assertEqual(set(card), {
                    "format", "status", "phase", "read_only", "engineering_approval",
                    "authorizes_dispatch", "authorizes_release", "local_reference", "measurements",
                })
                self.assertEqual(card["format"], "forgepcb.rc-slice-reference/1")
                self.assertEqual(card["status"], "REFERENCE_ONLY")
                self.assertEqual(card["phase"], label)
                self.assertIs(card["read_only"], True)
                for name in ("engineering_approval", "authorizes_dispatch", "authorizes_release"):
                    self.assertIs(card[name], False)
                self.assertEqual(card["local_reference"], LOCAL_REF)
                for section in card["measurements"].values():
                    self.assertEqual(set(section), {"retained_samples_sha256", "brackets"})
                    for bracket in section["brackets"]:
                        self.assertEqual(set(bracket), {
                            "name", "axis_unit", "ordinate_unit", "observed_channel",
                            "threshold", "lower", "upper",
                        })

    def test_incomplete_captures_never_display_a_nominal_or_partial_card(self):
        stimulus, ac, aw, step, sw = self.fixture
        no_step = rc.measure(stimulus, ac=ac, ac_window=aw)
        no_ac = rc.measure(stimulus, step=step, step_window=sw)
        wrong_units = rc.measure(stimulus, ac=replace(ac, axis_unit="kHz"), ac_window=aw,
                                 step=step, step_window=sw)
        stop = TAU * 4
        clipped_step = replace(step, points=tuple(row for row in step.points if row[0] <= stop))
        no_99 = rc.measure(stimulus, ac=ac, ac_window=aw, step=clipped_step,
                           step_window=replace(sw, stop_time_s=clipped_step.points[-1][0]))
        for result, gap in ((no_step, "step_samples_unavailable"), (no_ac, "ac_samples_unavailable"),
                            (wrong_units, "ac_axis_or_transfer_units_not_si"),
                            (no_99, "step_output_99_crossing_not_bracketed")):
            with self.subTest(gap=gap):
                self.assertEqual(result.status, "PARTIAL")
                self.assertIn(gap, (result.ac.gap, result.step.gap))
                self.assertIsNone(self._project(reading=replace(self.reading, measurement=result)))
        self.assertIsNone(view.project(None, selected=self.selected))

    def test_disagreement_in_each_selection_identity_field_denies_card(self):
        for field, other in (("revision", "revision-4"), ("board", "board-18"), ("page", "page-3"),
                             ("source_sha256", "d" * 64), ("run", OTHER_RUN)):
            with self.subTest(field=field):
                self.assertIsNone(self._project(selected=replace(self.selected, **{field: other})))

    def test_brackets_fail_closed_for_order_shape_wrong_origin_or_spliced_digest(self):
        input50, output63, output90, output99 = self.result.step.intersections
        ac = self.result.ac.intersections[0]
        late_row = replace(input50, lower=replace(input50.lower,index=output99.upper.index+1),
                           upper=replace(input50.upper,index=output99.upper.index+2))
        late_time = replace(input50, lower=replace(input50.lower,coordinate=output99.upper.coordinate+1),
                            upper=replace(input50.upper,coordinate=output99.upper.coordinate+2))
        replacements = (
            ("late_input_rows", (late_row, output63, output90, output99)),
            ("late_input_times", (late_time, output63, output90, output99)),
            ("swapped", (output63, input50, output90, output99)),
            ("missing", (input50, output63, output90)),
            ("wrong_channel", (replace(input50, observed_channel="output_voltage"), output63, output90, output99)),
            ("nonadjacent", (replace(input50, upper=replace(input50.upper, index=input50.upper.index+1)),
                             output63, output90, output99)),
            ("decreasing_axis", (replace(input50, upper=replace(input50.upper, coordinate=0)),
                                 output63, output90, output99)),
            ("no_crossing", (replace(input50, upper=replace(input50.upper, channels=(0.4, 0.0))),
                             output63, output90, output99)),
            ("other_run", (replace(input50, source=replace(input50.source, ref=f"{OTHER_RUN}/step/result.tsv")),
                           output63, output90, output99)),
            ("other_digest", (replace(input50, source=replace(input50.source, sha256="d" * 64)),
                              output63, output90, output99)),
            ("ac_digest_reused", tuple(replace(item, source=replace(item.source, sha256=ac.source.sha256))
                                       for item in (input50, output63, output90, output99))),
        )
        for case, items in replacements:
            with self.subTest(case=case):
                result = replace(self.result, step=replace(self.result.step, intersections=items))
                self.assertIsNone(self._project(reading=replace(self.reading, measurement=result)))

    def test_holder_compares_owner_profile_and_registered_branch_digests(self):
        _, ac, _, step, _ = self.fixture
        profile = SimpleNamespace(revision="revision-3", board="board-17", page="page-2", source=ORIGIN)
        owner = SimpleNamespace(profile=profile)
        ticket = object()
        port = Mock(spec_set=["bind", "take"])
        port.bind.return_value = ticket
        port.take.return_value = self.result
        with patch.object(current, "RunPort", return_value=port) as make_port:
            cards = holder.CardHolder()
            old = cards.select(owner, self.selected, ac.source.sha256, step.source.sha256)
            self.assertEqual(cards.card(old), self._project())
            make_port.assert_called_once_with(owner)
            port.bind.assert_called_once_with(RUN)
            port.take.assert_called_once_with(ticket)

            for ac_hash, step_hash in ((ac.source.sha256, "f" * 64), ("f" * 64, step.source.sha256)):
                bad = cards.select(owner, self.selected, ac_hash, step_hash)
                self.assertIsNone(cards.card(old))
                self.assertIsNone(cards.card(bad))

            owner.profile = SimpleNamespace(**{**vars(profile), "source": b"same labels, different origin"})
            wrong_source = cards.select(owner, self.selected, ac.source.sha256, step.source.sha256)
            self.assertIsNone(cards.card(wrong_source))

            owner.profile = profile
            live = cards.select(owner, self.selected, ac.source.sha256, step.source.sha256)
            self.assertFalse(cards.withdraw(old))
            # Replacing with field-identical but differently owned input during
            # take is still a withdrawal of the original registration's basis.
            def replace_owner(_):
                owner.profile = SimpleNamespace(**vars(profile))
                return self.result
            port.take.side_effect = replace_owner
            self.assertIsNone(cards.card(live))
            self.assertTrue(cards.withdraw(live))
            self.assertIsNone(cards.card(live))


    def test_holder_rechecks_current_registration_after_projection_before_delivery(self):
        _, ac, _, step, _ = self.fixture
        owner = SimpleNamespace(profile=SimpleNamespace(revision="revision-3", board="board-17",
                                                        page="page-2", source=ORIGIN))
        port = Mock(spec_set=["bind", "take"])
        port.bind.return_value = object()
        port.take.return_value = self.result
        cards = holder.CardHolder()
        with patch.object(current, "RunPort", return_value=port):
            stamp = cards.select(owner, self.selected, ac.source.sha256, step.source.sha256)

        def withdraw_after_projection(reading, *, selected):
            card = view.project(reading, selected=selected)
            self.assertIsNotNone(card, "control must reach delivery with an otherwise valid card")
            self.assertTrue(cards.withdraw(stamp))
            return card

        with patch.object(holder, "project", side_effect=withdraw_after_projection) as projection:
            self.assertIsNone(cards.card(stamp))
        projection.assert_called_once()
        self.assertIsNone(cards.card(stamp))
