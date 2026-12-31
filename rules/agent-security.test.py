"""Annotated scan fixture for ``semgrep test rules``.

Lines commented with a rule-id marker must produce exactly that finding; lines
commented with an ok marker must stay clean for that rule. This module is only
a scan target and is never imported by the Python test-suite.
"""
import ast
import json
import os
import subprocess


# ---------------------------------------------------------------------------
# agent-untrusted-tool-output-in-prompt
# ---------------------------------------------------------------------------


def untrusted_tool_output_in_prompt(
    tool_output, tool_result, observation, user_question, system_prompt
):
    # ruleid: agent-untrusted-tool-output-in-prompt
    prompt = f"System: {system_prompt}\nTool output: {tool_output}"
    # ruleid: agent-untrusted-tool-output-in-prompt
    messages = f"Answer using this observation: {tool_result}"
    # ruleid: agent-untrusted-tool-output-in-prompt
    prompt = "Tool said: " + tool_result
    # ruleid: agent-untrusted-tool-output-in-prompt
    prompt = "Tool said: {}".format(observation)
    # ruleid: agent-untrusted-tool-output-in-prompt
    answer = llm.invoke(f"Use this tool result: {tool_result}")
    # ok: agent-untrusted-tool-output-in-prompt
    prompt = f"Summarize this user question: {user_question}"
    # ok: agent-untrusted-tool-output-in-prompt
    prompt = "Tool output omitted for safety"
    # ok: agent-untrusted-tool-output-in-prompt
    summary = f"Tool output was {len(tool_output)} characters long"
    return prompt, messages, answer, summary


# ---------------------------------------------------------------------------
# agent-tool-executor-missing-policy
# ---------------------------------------------------------------------------


def execute_tool(name, args, guard):
    if name == "send_email":
        # ruleid: agent-tool-executor-missing-policy
        return send_email(**args)
    if name == "delete_record":
        # ruleid: agent-tool-executor-missing-policy
        return delete_record(args["record_id"])
    if name == "run_shell":
        # ruleid: agent-tool-executor-missing-policy
        return run_shell(args["cmd"])
    if name == "sync":
        # ruleid: agent-tool-executor-missing-policy
        return subprocess.run(args["cmd"])
    if name == "weather":
        # ok: agent-tool-executor-missing-policy
        return lookup_weather(args["city"])
    return None


def dispatch_action(name, args, guard):
    if guard.authorize(name, args):
        if name == "send_email":
            # ok: agent-tool-executor-missing-policy
            return send_email(**args)
        if name == "delete_record":
            # ok: agent-tool-executor-missing-policy
            return delete_record(args["record_id"])
    raise PermissionError("blocked")


def run_tool(name, args, guard):
    with guard.approval(name, args):
        if name == "delete_record":
            # ok: agent-tool-executor-missing-policy
            return delete_record(args["record_id"])
    raise PermissionError("blocked")


def notify_user(guard, address, body):
    # Not a tool-executor function name: out of scope for this rule.
    # ok: agent-tool-executor-missing-policy
    return send_email(to=address, subject="hi", body=body)


# ---------------------------------------------------------------------------
# agent-hardcoded-secret
# ---------------------------------------------------------------------------

# ruleid: agent-hardcoded-secret
API_KEY = "sk-live-0123456789abcdef"
# ruleid: agent-hardcoded-secret
client_secret = "secret_9f8e7d6c5b4a3210"
# ruleid: agent-hardcoded-secret
GITHUB_TOKEN = "ghp_FAKEFAKEFAKEFAKEFAKE1234"
# ruleid: agent-hardcoded-secret
aws_secret_access_key = "AKIAEXAMPLE000000000"
config = {}
# ruleid: agent-hardcoded-secret
config["api_key"] = "sk-proj-abcdef1234567890"

# ok: agent-hardcoded-secret
api_key = os.environ["LLM_API_KEY"]
# ok: agent-hardcoded-secret
token = get_secret("agent-token")
# ok: agent-hardcoded-secret
api_key = "your-api-key-here"
# ok: agent-hardcoded-secret
password = "hunter2"


# ---------------------------------------------------------------------------
# agent-unsafe-eval-of-model-output
# ---------------------------------------------------------------------------


def unsafe_eval(llm_output, model_response, agent_action, tool_output):
    # ruleid: agent-unsafe-eval-of-model-output
    first = eval(llm_output)
    # ruleid: agent-unsafe-eval-of-model-output
    exec(model_response, {})
    # ruleid: agent-unsafe-eval-of-model-output
    second = eval(agent_action["code"])
    # ok: agent-unsafe-eval-of-model-output
    safe_value = eval("2 + 2")
    # ok: agent-unsafe-eval-of-model-output
    payload = json.loads(tool_output)
    # ok: agent-unsafe-eval-of-model-output
    parsed = ast.literal_eval(llm_output)
    # ok: agent-unsafe-eval-of-model-output
    exec(trusted_bootstrap_code)
    return first, second, safe_value, payload, parsed
