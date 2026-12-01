"""Run real encrypted inference from a same-checkout development candidate."""

import argparse
import json
import secrets

from . import m1, m1_candidate
from . import m1_inference as inference
from .m1_campaign import processes


def infer(candidate, *, warm=False):
    stack = m1.Stack("kryvola-m1-" + secrets.token_hex(6), candidate=candidate)
    try:
        stack.start()
        startup = stack.verify()
        services = processes(stack) if warm else None
        first = inference.qualify(stack=stack, request_id=secrets.token_hex(8))
        requests = [first]
        if warm:
            inference.require(processes(stack) == services, "M1_LOCAL_SERVICE_RESTARTED")
            second = inference.qualify(stack=stack, request_id=secrets.token_hex(8))
            inference.require(processes(stack) == services, "M1_LOCAL_SERVICE_RESTARTED")
            inference.require(
                all(value != second["execution"][key] for key, value in first["execution"].items()),
                "M1_LOCAL_REQUEST_REUSED",
            )
            requests.append(second)
    finally:
        stack.close()
    return {
        "startup": startup,
        "requests": requests,
        "distribution": "DENY",
        "production_ready": False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--warm", action="store_true", help="repeat on the same services")
    args = parser.parse_args()
    folder = m1_candidate.build(m1_candidate.source_identity())
    print(json.dumps(infer(folder, warm=args.warm), sort_keys=True))


if __name__ == "__main__":
    main()
