#!/usr/bin/env python3
"""End-to-end MAYO stack-limit acceptance test for OQS OpenSSH on Linux."""
import os
import resource
import signal
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SSH_KEYGEN = ROOT / "ssh-keygen"
if not SSH_KEYGEN.is_file():
    raise SystemExit(f"OpenSSH ssh-keygen binary not found: {SSH_KEYGEN}")

env = os.environ.copy()
lib_dirs = [
    ROOT / "oqs" / "lib",
    ROOT / "oqs" / "lib64",
    ROOT / "oqs-test" / "tmp" / "lib",
    ROOT / "oqs-test" / "tmp" / "lib64",
]
existing = [str(path) for path in lib_dirs if path.is_dir()]
if existing:
    env["LD_LIBRARY_PATH"] = os.pathsep.join(existing + [env.get("LD_LIBRARY_PATH", "")])

soft, hard = resource.getrlimit(resource.RLIMIT_STACK)
print(f"CONTAINER_DEFAULT_RLIMIT_STACK_SOFT={soft}", flush=True)
print(f"CONTAINER_DEFAULT_RLIMIT_STACK_HARD={hard}", flush=True)
print(f"CONTAINER_DEFAULT_STACK_KIB={soft // 1024 if soft != resource.RLIM_INFINITY else 'unlimited'}", flush=True)

with tempfile.TemporaryDirectory(prefix="mayo-stack-") as tmp:
    work = Path(tmp)
    message = work / "message"
    message.write_text("MAYO stack-limit integration acceptance test" + chr(10), encoding="utf-8")

    def create_key(algorithm, kib):
        key = work / f"id_{algorithm}_{kib}"
        public_key = Path(str(key) + ".pub")
        identity = f"stack-{algorithm}-{kib}"
        allowed_signers = work / f"allowed_signers_{algorithm}_{kib}"

        result = subprocess.run(
            [str(SSH_KEYGEN), "-q", "-t", algorithm, "-f", str(key),
             "-N", "", "-C", "stack-limit-test"],
            env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, text=True,
        )
        print(f"ALGORITHM={algorithm} KEYGEN_EXIT_CODE={result.returncode}", flush=True)
        if result.stdout:
            print(result.stdout, end="", flush=True)
        if result.returncode != 0 or not public_key.is_file():
            raise SystemExit(f"FAIL: {algorithm} key generation failed")

        public_line = public_key.read_text(encoding="utf-8").strip()
        allowed_signers.write_text(
            f"{identity} {public_line}" + chr(10), encoding="utf-8"
        )
        return key, identity, allowed_signers

    def sign_and_verify(algorithm, kib, expected_return):
        key, identity, allowed_signers = create_key(algorithm, kib)
        signature = Path(str(message) + ".sig")
        signature.unlink(missing_ok=True)
        limit = kib * 1024

        def set_stack_limit():
            resource.setrlimit(resource.RLIMIT_STACK, (limit, limit))

        sign = subprocess.run(
            [str(SSH_KEYGEN), "-Y", "sign", "-f", str(key),
             "-n", "test", str(message)],
            env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, text=True, preexec_fn=set_stack_limit,
        )
        print(
            f"ALGORITHM={algorithm} STACK_LIMIT_KIB={kib} "
            f"SIGN_RETURN_CODE={sign.returncode}",
            flush=True,
        )
        if sign.stdout:
            print(sign.stdout, end="", flush=True)

        if expected_return == "SIGSEGV":
            if sign.returncode != -signal.SIGSEGV:
                raise SystemExit(
                    f"FAIL: expected {algorithm} signing to terminate with "
                    f"SIGSEGV (-{signal.SIGSEGV}) at {kib} KiB; "
                    f"got {sign.returncode}"
                )
            print(
                f"EXPECTED_FAILURE_CONFIRMED: {algorithm} SIGSEGV at {kib} KiB",
                flush=True,
            )
            return

        if sign.returncode != 0 or not signature.is_file():
            raise SystemExit(f"FAIL: {algorithm} signing failed at {kib} KiB")

        verify = subprocess.run(
            [str(SSH_KEYGEN), "-Y", "verify", "-f", str(allowed_signers),
             "-I", identity, "-n", "test", "-s", str(signature)],
            input=message.read_text(encoding="utf-8"), env=env, text=True,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        )
        print(
            f"ALGORITHM={algorithm} STACK_LIMIT_KIB={kib} "
            f"VERIFY_RETURN_CODE={verify.returncode}",
            flush=True,
        )
        if verify.stdout:
            print(verify.stdout, end="", flush=True)
        if verify.returncode != 0:
            raise SystemExit(
                f"FAIL: {algorithm} signature verification failed at {kib} KiB"
            )

    for algorithm in ("mayo2", "mayo3"):
        sign_and_verify(algorithm, 1024, expected_return=0)

    sign_and_verify("mayo5", 1024, expected_return="SIGSEGV")
    sign_and_verify("mayo5", 2048, expected_return=0)
    sign_and_verify("mayo5", 8192, expected_return=0)

print("PASS: MAYO OpenSSH stack-limit acceptance matrix completed", flush=True)
