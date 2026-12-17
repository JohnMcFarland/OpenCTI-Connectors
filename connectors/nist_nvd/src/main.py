import sys

from pycti import OpenCTIConnectorHelper

from cve_reported_runs import CVEReportedRunsConnector


def main():
    try:
        helper = OpenCTIConnectorHelper({})
    except SystemExit as e:
        print(
            f"[main] FATAL: OpenCTIConnectorHelper raised SystemExit({e.code}). "
            "This typically indicates a pycti/OpenCTI version mismatch, "
            "a failed connector registration, or a missing required env var "
            "(CONNECTOR_ID, CONNECTOR_NAME, CONNECTOR_SCOPE, OPENCTI_TOKEN).",
            flush=True,
        )
        sys.exit(e.code if e.code is not None else 1)
    except Exception as e:
        print(f"[main] FATAL: OpenCTIConnectorHelper init failed unexpectedly: {e}", flush=True)
        sys.exit(1)

    try:
        connector = CVEReportedRunsConnector(helper)
    except SystemExit as e:
        print(f"[main] FATAL: CVEReportedRunsConnector init raised SystemExit({e.code}).", flush=True)
        sys.exit(e.code if e.code is not None else 1)
    except Exception as e:
        helper.log_error(f"[main] FATAL: CVEReportedRunsConnector init failed: {e}")
        sys.exit(1)

    # NVD-SCHEDULE-V1: the first run starts at once, then every CVE_INTERVAL hours.
    connector.start()


if __name__ == "__main__":
    main()
