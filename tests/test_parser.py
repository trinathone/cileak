"""Tests for the scoped YAML subset parser (parse_workflow)."""

import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

import cileak  # noqa: E402


def parse(text):
    """Write text to a temp file and parse it as a workflow."""
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "wf.yml")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        return cileak.parse_workflow(path)


def steps_of(text):
    return parse(text).jobs[0].steps


JOBS = "jobs:\n  a:\n    steps:\n      - run: x\n"


class BasicParsingTests(unittest.TestCase):
    def test_simple_mapping_and_name(self):
        wf = parse("name: Build\non: push\njobs:\n  a:\n    steps:\n      - run: echo hi\n")
        self.assertEqual(wf.name, "Build")
        self.assertEqual(len(wf.jobs), 1)
        self.assertEqual(wf.jobs[0].name, "a")

    def test_name_defaults_to_file_stem(self):
        wf = parse("on: push\n" + JOBS)
        self.assertEqual(wf.name, "wf")

    def test_nested_jobs_and_steps(self):
        text = (
            "on: push\n"
            "jobs:\n"
            "  one:\n"
            "    runs-on: ubuntu-latest\n"
            "    steps:\n"
            "      - name: first\n"
            "        run: echo 1\n"
            "      - name: second\n"
            "        run: echo 2\n"
            "  two:\n"
            "    steps:\n"
            "      - run: echo 3\n"
        )
        wf = parse(text)
        self.assertEqual([j.name for j in wf.jobs], ["one", "two"])
        self.assertEqual([s.name for s in wf.jobs[0].steps], ["first", "second"])
        self.assertEqual(len(wf.jobs[1].steps), 1)
        self.assertEqual(wf.jobs[1].steps[0].run, "echo 3")

    def test_step_name_falls_back_to_uses_then_index(self):
        steps = steps_of(
            "jobs:\n  a:\n    steps:\n      - uses: actions/checkout@v4\n      - run: echo x\n")
        self.assertEqual(steps[0].name, "actions/checkout@v4")
        self.assertEqual(steps[1].name, "step 2")

    def test_list_items_at_same_indent_as_key(self):
        text = (
            "on:\n"
            "  push:\n"
            "    branches:\n"
            "    - main\n"
            "jobs:\n"
            "  a:\n"
            "    steps:\n"
            "      - run: echo hi\n"
        )
        wf = parse(text)
        self.assertEqual(wf.triggers, ["push"])
        self.assertEqual(len(wf.jobs[0].steps), 1)

    def test_literal_block_scalar_keeps_trailing_newline(self):
        text = (
            "jobs:\n"
            "  a:\n"
            "    steps:\n"
            "      - run: |\n"
            "          echo one\n"
            "          echo two\n"
        )
        self.assertEqual(steps_of(text)[0].run, "echo one\necho two\n")

    def test_strip_block_scalar_has_no_trailing_newline(self):
        text = (
            "jobs:\n"
            "  a:\n"
            "    steps:\n"
            "      - run: |-\n"
            "          echo one\n"
            "          echo two\n"
        )
        self.assertEqual(steps_of(text)[0].run, "echo one\necho two")

    def test_block_scalar_preserves_relative_indentation(self):
        text = (
            "jobs:\n"
            "  a:\n"
            "    steps:\n"
            "      - run: |\n"
            "          if true; then\n"
            "            echo nested\n"
            "          fi\n"
            "      - run: echo after\n"
        )
        steps = steps_of(text)
        self.assertEqual(steps[0].run, "if true; then\n  echo nested\nfi\n")
        self.assertEqual(steps[1].run, "echo after")

    def test_block_scalar_ends_at_dedent(self):
        text = (
            "jobs:\n"
            "  a:\n"
            "    steps:\n"
            "      - run: |\n"
            "          echo in\n"
            "        name: after-run\n"
        )
        step = steps_of(text)[0]
        self.assertEqual(step.run, "echo in\n")
        self.assertEqual(step.name, "after-run")

    def test_single_quoted_scalar(self):
        step = steps_of(
            "jobs:\n  a:\n    steps:\n      - name: 'it''s fine'\n        run: echo\n")[0]
        self.assertEqual(step.name, "it's fine")

    def test_double_quoted_scalar_with_escapes(self):
        step = steps_of(
            'jobs:\n  a:\n    steps:\n      - name: "say \\"hi\\"\\tnow"\n        run: echo\n')[0]
        self.assertEqual(step.name, 'say "hi"\tnow')

    def test_quoted_scalar_keeps_hash(self):
        step = steps_of(
            "jobs:\n  a:\n    steps:\n      - name: 'a # not comment'\n        run: echo\n")[0]
        self.assertEqual(step.name, "a # not comment")

    def test_inline_comment_is_stripped(self):
        step = steps_of(
            "jobs:\n  a:\n    steps:\n      - name: build  # a comment\n        run: make # more\n")[0]
        self.assertEqual(step.name, "build")
        self.assertEqual(step.run, "make")

    def test_full_line_comments_and_blank_lines_ignored(self):
        text = (
            "# top comment\n"
            "\n"
            "jobs:\n"
            "  # inside\n"
            "  a:\n"
            "\n"
            "    steps:\n"
            "      # before step\n"
            "      - run: echo hi\n"
        )
        self.assertEqual(steps_of(text)[0].run, "echo hi")

    def test_flow_mapping_in_with(self):
        text = (
            "jobs:\n"
            "  a:\n"
            "    steps:\n"
            "      - uses: some/action@v1\n"
            "        with: {token: abc, mode: \"fast\"}\n"
        )
        self.assertEqual(steps_of(text)[0].with_args, {"token": "abc", "mode": "fast"})

    def test_flow_mapping_in_env(self):
        text = (
            "jobs:\n"
            "  a:\n"
            "    steps:\n"
            "      - run: echo\n"
            "        env: {A: one, B: two}\n"
        )
        env = steps_of(text)[0].env
        self.assertEqual(env["A"], "one")
        self.assertEqual(env["B"], "two")

    def test_leading_bom_and_document_marker_tolerated(self):
        wf = parse("\ufeff---\nname: Z\n" + JOBS)
        self.assertEqual(wf.name, "Z")


class ParserErrorTests(unittest.TestCase):
    def test_anchor_on_mapping_rejected(self):
        text = (
            "jobs:\n"
            "  a:\n"
            "    steps:\n"
            "      - run: echo\n"
            "        env: &base\n"
            "          A: 1\n"
        )
        with self.assertRaises(ValueError):
            parse(text)

    def test_anchor_on_scalar_rejected(self):
        with self.assertRaises(ValueError):
            parse("name: &n Build\n" + JOBS)

    def test_alias_rejected(self):
        with self.assertRaises(ValueError):
            parse("name: *base\n" + JOBS)

    def test_merge_key_rejected(self):
        text = (
            "jobs:\n"
            "  a:\n"
            "    steps:\n"
            "      - run: echo\n"
            "        env:\n"
            "          <<: *base\n"
        )
        with self.assertRaises(ValueError):
            parse(text)

    def test_tab_indentation_rejected(self):
        with self.assertRaises(ValueError):
            parse("jobs:\n\ta:\n\t\tsteps: []\n")

    def test_multi_document_rejected(self):
        with self.assertRaises(ValueError):
            parse("name: one\n" + JOBS + "---\nname: two\n")

    def test_empty_file_rejected(self):
        with self.assertRaises(ValueError):
            parse("\n# only a comment\n")

    def test_error_message_has_line_number(self):
        with self.assertRaises(ValueError) as ctx:
            parse("name: ok\nbad: *ref\n")
        self.assertIn("line 2", str(ctx.exception))

    def test_nested_flow_collection_rejected(self):
        text = "jobs:\n  a:\n    steps:\n      - uses: x\n        with: {a: [1, 2]}\n"
        with self.assertRaises(ValueError):
            parse(text)


class EnvMergeTests(unittest.TestCase):
    TEXT = (
        "on: push\n"
        "env:\n"
        "  WF_ONLY: wf\n"
        "  SHARED: from-workflow\n"
        "  JOB_SHARED: from-workflow\n"
        "jobs:\n"
        "  a:\n"
        "    env:\n"
        "      JOB_ONLY: job\n"
        "      SHARED: from-job\n"
        "      JOB_SHARED: from-job\n"
        "    steps:\n"
        "      - run: echo\n"
        "        env:\n"
        "          STEP_ONLY: step\n"
        "          SHARED: from-step\n"
        "      - run: echo second\n"
    )

    def test_all_levels_visible_on_step(self):
        env = steps_of(self.TEXT)[0].env
        self.assertEqual(env["WF_ONLY"], "wf")
        self.assertEqual(env["JOB_ONLY"], "job")
        self.assertEqual(env["STEP_ONLY"], "step")

    def test_step_wins_over_job_and_workflow(self):
        self.assertEqual(steps_of(self.TEXT)[0].env["SHARED"], "from-step")

    def test_job_wins_over_workflow(self):
        self.assertEqual(steps_of(self.TEXT)[0].env["JOB_SHARED"], "from-job")

    def test_step_env_does_not_leak_to_next_step(self):
        second = steps_of(self.TEXT)[1].env
        self.assertNotIn("STEP_ONLY", second)
        self.assertEqual(second["SHARED"], "from-job")
        self.assertEqual(second["WF_ONLY"], "wf")

    def test_env_binding_uses_merged_env(self):
        text = (
            "env:\n"
            "  TOK: ${{ secrets.WF_TOKEN }}\n"
            "jobs:\n"
            "  a:\n"
            "    steps:\n"
            "      - run: echo\n"
        )
        self.assertEqual(steps_of(text)[0].env_binding, {"TOK": "WF_TOKEN"})

    def test_env_lines_point_at_definition(self):
        text = (
            "env:\n"
            "  A: 1\n"
            "jobs:\n"
            "  a:\n"
            "    steps:\n"
            "      - run: echo\n"
            "        env:\n"
            "          B: 2\n"
        )
        step = steps_of(text)[0]
        self.assertEqual(step.env_lines["A"], 2)
        self.assertEqual(step.env_lines["B"], 8)


class StepFieldTests(unittest.TestCase):
    def test_uses_and_with_parsed(self):
        text = (
            "jobs:\n"
            "  a:\n"
            "    steps:\n"
            "      - uses: docker/login-action@v3\n"
            "        with:\n"
            "          registry: ghcr.io\n"
            "          password: ${{ secrets.GHCR_PAT }}\n"
        )
        step = steps_of(text)[0]
        self.assertEqual(step.uses, "docker/login-action@v3")
        self.assertIsNone(step.run)
        self.assertEqual(step.with_args["registry"], "ghcr.io")
        self.assertEqual(step.with_args["password"], "${{ secrets.GHCR_PAT }}")

    def test_with_lines_point_at_arg(self):
        text = (
            "jobs:\n"
            "  a:\n"
            "    steps:\n"
            "      - uses: x/y@v1\n"
            "        with:\n"
            "          one: 1\n"
            "          two: 2\n"
        )
        step = steps_of(text)[0]
        self.assertEqual(step.with_lines["one"], 6)
        self.assertEqual(step.with_lines["two"], 7)

    def test_step_line_is_dash_line(self):
        text = (
            "jobs:\n"             # 1
            "  a:\n"              # 2
            "    steps:\n"        # 3
            "      - run: a\n"    # 4
            "      - name: b\n"   # 5
            "        run: b\n"    # 6
        )
        steps = steps_of(text)
        self.assertEqual(steps[0].line, 4)
        self.assertEqual(steps[1].line, 5)

    def test_run_start_line_for_block_scalar(self):
        text = (
            "name: t\n"                 # 1
            "on: push\n"                # 2
            "jobs:\n"                   # 3
            "  a:\n"                    # 4
            "    steps:\n"              # 5
            "      - name: go\n"        # 6
            "        run: |\n"          # 7
            "          echo first\n"    # 8
            "          echo second\n"   # 9
        )
        self.assertEqual(steps_of(text)[0].run_start_line, 8)

    def test_run_start_line_for_inline_run(self):
        text = (
            "jobs:\n"
            "  a:\n"
            "    steps:\n"
            "      - name: x\n"
            "      - run: echo inline\n"
        )
        steps = steps_of(text)
        self.assertEqual(steps[1].run_start_line, 5)
        self.assertEqual(steps[0].run_start_line, 0)

    def test_run_start_line_second_step_after_block(self):
        text = (
            "jobs:\n"              # 1
            "  a:\n"               # 2
            "    steps:\n"         # 3
            "      - run: |\n"     # 4
            "          echo a\n"   # 5
            "          echo b\n"   # 6
            "      - run: |-\n"    # 7
            "          echo c\n"   # 8
        )
        steps = steps_of(text)
        self.assertEqual(steps[0].run_start_line, 5)
        self.assertEqual(steps[1].run_start_line, 8)


class TriggerTests(unittest.TestCase):
    def test_string_trigger(self):
        self.assertEqual(parse("on: push\n" + JOBS).triggers, ["push"])

    def test_mapping_triggers(self):
        text = "on:\n  push:\n    branches: [main]\n  pull_request:\n  workflow_dispatch:\n" + JOBS
        self.assertEqual(parse(text).triggers, ["push", "pull_request", "workflow_dispatch"])

    def test_list_triggers(self):
        text = "on:\n  - push\n  - pull_request\n" + JOBS
        self.assertEqual(parse(text).triggers, ["push", "pull_request"])

    def test_flow_sequence_triggers(self):
        self.assertEqual(parse("on: [push, pull_request]\n" + JOBS).triggers,
                         ["push", "pull_request"])

    def test_no_trigger_section(self):
        self.assertEqual(parse(JOBS).triggers, [])


if __name__ == "__main__":
    unittest.main()
