"""Retired hypothetical package-release wrapper; no release command is run.

Service image releases use the services Makefile images and push targets.
"""
import sys


def main():
    print(
        "release_intake is retired: no package release workflow is defined. "
        "Use make -C rl-openshell/services images or push with DEPENDENCY_INPUTS. "
        "These targets screen operator-supplied dependency metadata; OCI bytes remain unassessed.",
        file=sys.stderr,
    )
    return 2


if __name__ == "__main__":
    sys.exit(main())
