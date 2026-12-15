from __future__ import annotations

import contextlib
import errno
import os
import re
import shlex
import shutil
import subprocess
import tarfile
import tempfile
import time
import warnings
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from pathlib import Path
from subprocess import Popen
from typing import TYPE_CHECKING, Dict, List, TypedDict

import docker
import jinja2
import requests
import semantic_version as sv

from agent.base import Base
from agent.build_credentials import (
    BUILD_PREFIX,
    GITHUB_URL,
    git_fetch_environment,
    validate_clone_urls,
    wait_for_credentials,
)
from agent.build_queue import remote_build_queue
from agent.build_utils.validations import check_python_syntax, get_package_manager_files
from agent.exceptions import AgentException, RegistryDownException
from agent.job import Job, Step, job, step
from agent.registry_credentials import (
    registry_reference,
    resolve_registry,
)
from agent.utils import is_registry_healthy

if TYPE_CHECKING:
    from typing import Literal

    from agent.build_utils.validations import PackageManagers

    OutputKey = Literal["build", "push"]
    Output = Dict[OutputKey, List[str]]


class _RuntimeGitAppInfo(TypedDict, total=False):
    git_app_source: str


class AppInfo(_RuntimeGitAppInfo):
    app: str
    url: str
    release: str
    source: str
    hash: str
    branch: str


class PatchBuildAppInfo(TypedDict):
    app: str
    url: str
    hash: str


class PushStage(str, Enum):
    CREDENTIAL = "credential"
    ENGINE = "engine"
    HEALTH_BEFORE = "registry_health_before"
    PUSH = "push"
    HEALTH_AFTER = "registry_health_after"


class RegistryPushFailure(AgentException):
    def __init__(self, diagnostic):
        super().__init__({"push_failure": diagnostic})


class CloneError(AgentException):
    pass


class ContextValidationError(AgentException):
    def __init__(
        self,
        message: str,
        app: str | None = None,
        actual: str | None = None,
        expected: str | None = None,
        package: str | None = None,
        invalid_releases: list[dict[str, str]] | None = None,
    ):
        super().__init__(
            {
                "message": message,
                "app": app,
                "actual": actual,
                "expected": expected,
                "package": package,
                "invalid_releases": invalid_releases,
            }
        )


class BuildWarning(Warning):
    pass


@dataclass
class JobContext:
    job: Job | None = None
    step: Step | None = None


class JobMixin:
    _job_context: JobContext

    @property
    def job_record(self):
        if self._job_context.job is None:
            self._job_context.job = Job()
        return self._job_context.job

    @property
    def step_record(self):
        if self._job_context.step is None:
            self._job_context.step = Step()
        return self._job_context.step

    @step_record.setter
    def step_record(self, value):
        self._job_context.step = value


@dataclass
class ContextManager(Base, JobMixin):
    # We need to keep the job context same everywhere.
    # Therefore pass this from the ImageBuilder
    _job_context: JobContext
    clone_instructions: list[AppInfo]
    group: str
    build_name: str
    dockerfile: str
    platform: Literal["arm64", "x86_64"]
    build_config_path: str = field(
        default_factory=lambda: os.path.join(os.getcwd(), "repo", "agent", "build_configs")
    )
    deploy_candidate_params: dict = field(default_factory=dict)
    ssh_keys: dict | None = None

    def __post_init__(self):
        super().__init__()
        self.output: dict[str, list[str]] = {"pre-build": []}
        self.build_directory = os.path.join(get_builds_directory(), self.group, self.build_name)

    def _run_git_command(self, command: str, cwd: str, *, env=None) -> str:
        """Run a git command in a directory"""
        process = Popen(
            shlex.split(command),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            cwd=cwd,
            env=env,
            universal_newlines=True,
        )
        output, _ = process.communicate()
        return_code = process.returncode

        self.build_failed = return_code != 0

        # The authenticated subprocess can echo request details on failure.
        # Never expose its output, env, or exception to Agent Job and Step data.
        if env is not None:
            if return_code:
                raise CloneError("Authenticated Git fetch failed")
            return "Authenticated Git fetch succeeded"

        if return_code != 0:
            raise CloneError(f"Git command failed: {command}\nOutput: {output}")

        return output

    def _copy_build_config_files(self):
        """Copy generic build config files to the build context"""
        for filename in ["common_site_config.json", "supervisord.conf", ".vimrc"]:
            shutil.copy(os.path.join(self.build_config_path, filename), self.build_directory)

        shutil.copytree(
            os.path.join(self.build_config_path, "redis"),
            os.path.join(self.build_directory, "redis"),
        )

    def _generate_build_config_files(self):
        """Generate redis and supervisor config for build"""
        configs_to_generate = ["redis-cache.conf", "redis-queue.conf", "supervisor.conf"]
        template_folder = os.path.join(self.build_config_path, "config")
        dest_folder = os.path.join(self.build_directory, "config")

        if not os.path.exists(dest_folder):
            os.makedirs(dest_folder, exist_ok=True)

        for config in configs_to_generate:
            template_config_file = os.path.join(template_folder, config)
            with open(template_config_file, "r") as file:
                template = jinja2.Template(file.read())

            rendered_config = template.render(doc=self.deploy_candidate_params, platform=self.platform)
            rendered_config_path = os.path.join(dest_folder, config)

            with open(rendered_config_path, "w") as output_file:
                output_file.write(rendered_config)

        if self.ssh_keys:
            self._write_ssh_key_files(dest_folder)

    def _write_ssh_key_files(self, config_dir: str):
        ssh_dir = os.path.join(config_dir, "ssh")
        os.makedirs(ssh_dir, exist_ok=True)

        shutil.copy(os.path.join(self.build_config_path, "config", "ssh", "sshd_config"), ssh_dir)

        host = self.ssh_keys["host"]
        host_key_path = os.path.join(ssh_dir, "ssh_host_rsa_key")
        with open(host_key_path, "w") as f:
            f.write(host["private_key"])
        # Corrent permissions of this file to ensure ssh doesn't complain
        os.chmod(host_key_path, 0o600)
        with open(os.path.join(ssh_dir, "ssh_host_rsa_key.pub"), "w") as f:
            f.write(host["public_key"])
        with open(os.path.join(ssh_dir, "ssh_host_rsa_key-cert.pub"), "w") as f:
            f.write(host["certificate"])
        with open(os.path.join(ssh_dir, "ca.pub"), "w") as f:
            f.write(host["ca_public_key"])
        with open(os.path.join(ssh_dir, "principals"), "w") as f:
            f.write(host["principals"])

    def _clone_repository(self, app_info: AppInfo, clone_dir: str, token=None):
        """Clone the repository for the given app"""
        source = app_info["source"]
        commit_hash = app_info["hash"]
        clone_path = os.path.join(clone_dir, source, commit_hash[:10])

        if os.path.exists(clone_path):
            return f"git clone {app_info['app']} CACHED\n"

        if app_info.get("git_app_source") and token is None:
            raise CloneError("Private Git clone requires a runtime credential")
        os.makedirs(clone_path, exist_ok=True)

        commands = [
            "git init",
            f"git remote add origin {app_info['url']}",
            "git config credential.helper ''",
            f"git fetch --no-write-fetch-head --depth 1 origin {commit_hash}",
            f"git checkout -B {app_info['branch']}",
            f"git checkout {commit_hash}",
        ]

        output = f"git clone {app_info['app']}\n"
        try:
            for command in commands:
                if token is not None and command.startswith("git fetch "):
                    env = git_fetch_environment(app_info["url"], token)
                    try:
                        result = self._run_git_command(command, cwd=clone_path, env=env)
                    except OSError:
                        raise CloneError("Authenticated Git fetch could not start") from None
                else:
                    result = self._run_git_command(command, cwd=clone_path)
                output += result + "\n"
        except CloneError as e:
            cleanup_parital_clones(clone_path)
            error_output = e.data.get("output", "") if isinstance(e.data, dict) else str(e.data)
            raise CloneError(
                {"traceback": f"Failed to clone repository for {app_info['app']} - {error_output}"}
            ) from None

        return output

    def _app_credentials_needed(self, clone_directory):
        missing = []
        for app in self.clone_instructions:
            if not app.get("git_app_source"):
                continue
            source = app["source"]
            if (
                not re.fullmatch(re.escape(BUILD_PREFIX) + r"[A-Za-z0-9_.-]+", source)
                or not GITHUB_URL.fullmatch(app["url"])
                or not re.fullmatch(r"[a-f0-9]{40}", app["hash"])
            ):
                raise CloneError("Invalid private clone identity")
            path = Path(clone_directory) / source / app["hash"][:10]
            if not path.exists():
                missing.append(app)
                continue
            self._verify_private_clone_cache(path, app)
        return missing

    @staticmethod
    def _verify_private_clone_cache(path: Path, app: AppInfo) -> None:
        # A warm cache may be used only for the same clean remote and exact checkout.
        git_directory = path / ".git"
        if (
            path.is_symlink()
            or git_directory.is_symlink()
            or (git_directory / "config").is_symlink()
            or (git_directory / "FETCH_HEAD").exists()
        ):
            raise CloneError("Private clone cache must be rebuilt")
        local_config = subprocess.run(
            ["git", "config", "--local", "--no-includes", "--name-only", "--list"],
            cwd=path,
            capture_output=True,
            text=True,
        )
        expected_keys = {
            "core.repositoryformatversion",
            "core.filemode",
            "core.bare",
            "core.logallrefupdates",
            "remote.origin.url",
            "remote.origin.fetch",
            "credential.helper",
        }
        if local_config.returncode or set(local_config.stdout.splitlines()) - expected_keys:
            raise CloneError("Private clone cache configuration changed")
        checks = (
            ("git rev-parse HEAD", app["hash"]),
            ("git config --local --get remote.origin.url", app["url"]),
        )
        for command, expected in checks:
            result = subprocess.run(shlex.split(command), cwd=path, capture_output=True, text=True)
            if result.returncode or result.stdout.strip() != expected:
                raise CloneError("Private clone cache identity changed")

    @step("Clone Repositories")
    def clone_repositories(self):
        """Clone the apps passed from build instructions"""
        clone_directory = get_clone_directory()
        self.output["pre-build"] = []

        missing = self._app_credentials_needed(clone_directory)
        credentials = wait_for_credentials(self.job_record.model.id, missing) if missing else {}
        for app_info in self.clone_instructions:
            self.output["pre-build"].append(
                self._clone_repository(app_info, clone_directory, credentials.pop(app_info["source"], None)),
            )
            self.publish_data(self.output)

        return self.output["pre-build"]

    def _parse_additional_packages(self) -> list[str]:
        """Parse pyproject to get the additional packages"""
        repo_path_map = {}
        for app_info in self.clone_instructions:
            repo_path_map[app_info["app"]] = os.path.join(self.build_directory, "apps", app_info["app"])

        pmf = get_package_manager_files(repo_path_map)
        packages = []
        for app in pmf:
            pyproject = pmf[app]["pyproject"] or {}
            deps = pyproject.get("deploy", {}).get("dependencies", {})
            pkgs = deps.get("apt", {}).get("packages", [])

            for p in pkgs:
                p = p.strip()
                packages.append(p)

        return packages

    def _inject_additional_packages(self, packages: list[str]):
        """This hack simply injects the additional packages discovered post cloning"""
        if not packages:
            return

        end_marker = "RUN test -f /usr/bin/mariadb-dump || ln -s /usr/bin/mysqldump /usr/bin/mariadb-dump"
        dockerfile_path = os.path.join(self.build_directory, "Dockerfile")

        lines = []
        for package in packages:
            lines.append(
                f"RUN apt-get update \\\n"
                f"  && apt-get install --yes --no-install-suggests --no-install-recommends {package} \\\n"
                "  && rm -rf /var/lib/apt/lists/* \\\n"
                f"  `#stage-pre-{package}`"
            )

        injection = "\n\n".join(lines)

        with open(dockerfile_path, "r") as f:
            content = f.read()

        content = content.replace(end_marker, f"{injection}\n\n{end_marker}", 1)

        with open(dockerfile_path, "w") as f:
            f.write(content)

    @step("Prepare Build Context")
    def prepare_build_context(self):
        """Clone the apps passed from build instructions and return the build context directory path"""
        clone_directory = get_clone_directory()

        if not os.path.exists(self.build_directory):
            os.makedirs(self.build_directory, exist_ok=True)

        for app_info in self.clone_instructions:
            source_path = os.path.join(clone_directory, app_info["source"], app_info["hash"][:10])
            dest_path = os.path.join(self.build_directory, "apps", app_info["app"])

            if os.path.exists(dest_path):
                shutil.rmtree(dest_path)

            shutil.copytree(source_path, dest_path, symlinks=True)

        self._copy_build_config_files()
        self._generate_build_config_files()

        with open(os.path.join(self.build_directory, "Dockerfile"), "w") as dockerfile:
            dockerfile.write(self.dockerfile)

        with open(os.path.join(self.build_directory, "apps.txt"), "w") as apps_file:
            apps_file.write(
                "\n".join([app_info["app"] for app_info in self.clone_instructions]) + "\n",
            )

        additional_packages = self._parse_additional_packages()
        self._inject_additional_packages(additional_packages)


@dataclass
class ValidationManager(Base, JobMixin):
    _job_context: JobContext
    dependencies: dict[str, str]
    clone_instructions: list[AppInfo]

    def get_dependency_version(self, dependency_name: str) -> str | None:
        for dep, version in self.dependencies.items():
            if dep.replace("_VERSION", "").casefold() == dependency_name.casefold():
                return version

        raise Exception(f"Dependency version not found for {dependency_name}")

    @step("Run Validations")
    def validate(self, apps: list[str], build_directory: str):
        repo_path_map = {}
        for app in apps:
            repo_path_map[app] = os.path.join(build_directory, "apps", app)

        self.pmf = get_package_manager_files(repo_path_map)
        self._validate()

    def _validate(self):
        self._validate_repositories()
        self._validate_python_dependency_files()
        self._validate_python_requirement()
        self._validate_node_requirement()
        self._validate_frappe_dependencies()

    @staticmethod
    def check_version(actual: str, expected: str) -> bool:
        # Python version mentions on press dont mention the patch version.
        if actual.count(".") == 1:
            actual += ".0"

        sv_actual = sv.Version(actual)
        try:
            sv_expected = sv.SimpleSpec(expected)
        except ValueError:
            sv_expected = sv.NpmSpec(expected)

        return sv_actual in sv_expected

    def _validate_repositories(self):
        invalid_releases = []
        for app, pm in self.pmf.items():
            invalidation_reason = check_python_syntax(pm["repo_path"])

            if invalidation_reason:
                app_info = next((info for info in self.clone_instructions if info["app"] == app), None)

                if not app_info:
                    continue

                invalid_releases.append(
                    {"app": app, "invalid_release": app_info["release"], "reason": invalidation_reason}
                )

        if invalid_releases:
            # This needs to be addressed in the process_job_updates function
            # To handle this structure of multiple invalid releases
            # Ensuring next deploys with these releases don't run since they are invalid
            raise ContextValidationError("Invalid release found", invalid_releases=invalid_releases)

    def _validate_python_requirement(self):
        actual = self.get_dependency_version("python")
        for app, pm in self.pmf.items():
            self._validate_python_version(app, actual, pm)

    def _validate_python_version(self, app: str, actual: str, pm: PackageManagers):
        expected = (pm["pyproject"] or {}).get("project", {}).get("requires-python")
        if expected is None or self.check_version(actual, expected):
            return

        # Do not change args without updating deploy_notifications.py
        raise ContextValidationError(
            "Incompatible Python version found",
            app,
            actual,
            expected,
        )

    def _validate_node_requirement(self):
        actual = self.get_dependency_version("node")
        for app, pm in self.pmf.items():
            self._validate_node_version(app, actual, pm)

    def _validate_node_version(self, app: str, actual: str, pm: PackageManagers):
        for pckj in pm["packagejsons"]:
            expected = pckj.get("engines", {}).get("node")
            if expected is None or self.check_version(actual, expected):
                continue

            package_name = pckj.get("name")

            # Do not change args without updating deploy_notifications.py
            raise ContextValidationError(
                "Incompatible Node version found",
                app,
                actual,
                expected,
                package_name,
            )

    def _validate_frappe_dependencies(self):
        for app, pm in self.pmf.items():
            if (pypr := pm["pyproject"]) is None:
                continue

            frappe_deps = pypr.get("tool", {}).get("bench", {}).get("frappe-dependencies")
            if not frappe_deps:
                continue

            self._check_frappe_dependencies(app, frappe_deps)

    def _check_frappe_dependencies(self, app: str, frappe_deps: dict[str, str]):
        for dep_app, expected in frappe_deps.items():
            actual = self._get_app_version(dep_app)
            if not actual or sv.Version(actual) in sv.SimpleSpec(expected):
                continue

            # Do not change args without updating deploy_notifications.py
            raise Exception(
                "Incompatible app version found",
                app,
                dep_app,
                actual,
                expected,
            )

    def _get_app_version(self, app: str) -> str | None:
        pm = self.pmf.get(app)
        if not pm:
            return None

        pyproject = pm["pyproject"] or {}
        version = pyproject.get("project", {}).get("version")

        if isinstance(version, str):
            return version

        init_path = Path(pm["repo_path"]) / app / "__init__.py"
        if not init_path.is_file():
            return None

        with init_path.open("r", encoding="utf-8") as init:
            for line in init:
                if not (line.startswith("__version__ =") or line.startswith("VERSION =")):
                    continue

                if version := line.split("=")[1].strip().strip("\"'"):
                    return version

                break

        return None

    def _validate_python_dependency_files(self) -> None:
        """Check pyproject.toml and requirements.txt for each app."""
        for app, pm in self.pmf.items():
            repo_path = Path(pm["repo_path"])
            has_pyproject = (repo_path / "pyproject.toml").exists()
            has_requirements = (repo_path / "requirements.txt").exists()

            if not has_pyproject and not has_requirements:
                raise ContextValidationError(
                    "No python dependency file found",
                    app,
                )

            if has_pyproject and has_requirements:
                warnings.warn(
                    f"Both pyproject.toml and requirements.txt found for app '{app}'. "
                    "pyproject.toml file will have precedence.",
                    BuildWarning,
                    stacklevel=2,
                    source={"app": app},
                )

            elif has_requirements and not has_pyproject:
                warnings.warn(
                    f"App '{app}' uses only requirements.txt. Consider migrating to pyproject.toml.",
                    BuildWarning,
                    stacklevel=2,
                    source={"app": app},
                )


class ImageBuilder(Base, JobMixin):
    output: Output

    def __init__(
        self,
        image_repository: str,
        image_tag: str,
        no_cache: bool,
        no_push: bool,
        registry: dict,
        platform: str,
        build_token: str,
        dockerfile: str,
        clone_instructions: list[AppInfo],
        group: str,
        build_name: str,
        deploy_candidate_params: dict,
        ssh_keys: dict | None = None,
    ) -> None:
        super().__init__()
        validate_clone_urls(clone_instructions)

        # Image push params
        self.image_repository = image_repository
        self.image_tag = image_tag
        self.registry = registry_reference(registry)
        if platform not in ("arm64", "x86_64"):
            raise ValueError(f"Invalid platform '{platform}'")
        self.platform = platform

        self._job_context = JobContext()

        self.context_manager = ContextManager(
            clone_instructions=clone_instructions,
            build_name=build_name,
            group=group,
            dockerfile=dockerfile,
            deploy_candidate_params=deploy_candidate_params,
            platform=platform,
            ssh_keys=ssh_keys,
            _job_context=self._job_context,
        )
        self.build_directory = self.context_manager.build_directory
        self.validation_manager = ValidationManager(
            _job_context=self._job_context,
            dependencies=deploy_candidate_params.get("dependencies"),
            clone_instructions=clone_instructions,
        )

        self.no_cache = no_cache
        self.no_push = no_push
        self.last_published = datetime.now()
        self.build_failed = False
        self.build_token = build_token
        self.secret_path = None

        cwd = os.getcwd()
        self.config_file = os.path.join(cwd, "config.json")
        self.build_config_path = os.path.join(os.getcwd(), "repo", "agent", "build_configs")

        # Lines from build and push are sent to press for processing
        # and updating the respective Deploy Candidate
        self.output = {"build": [], "push": []}
        self.push_output_lines = []

    def tar_build_context(self) -> str:
        """Tar the build context to send to the build process"""
        tmp_file_path = tempfile.mkstemp(suffix=".tar.gz")[1]
        with tarfile.open(tmp_file_path, "w:gz", compresslevel=5) as tar:
            tar.add(self.build_directory, arcname=".")

        return tmp_file_path

    @job("Run Remote Builder", priority=remote_build_queue())
    def run_remote_builder(self):
        self.context_manager.clone_repositories()
        self.context_manager.prepare_build_context()
        self.validation_manager.validate(
            apps=[app_info["app"] for app_info in self.context_manager.clone_instructions],
            build_directory=self.build_directory,
        )
        context_tar_filepath = self.tar_build_context()

        try:
            return self._build_and_push(context_tar_filepath)
        finally:
            self._cleanup_context(context_tar_filepath)

    def _build_and_push(self, context_tar_filepath: str):
        self._build_image(context_tar_filepath=context_tar_filepath)
        if not self.build_failed and not self.no_push:
            self._push_docker_image()
        return self.data

    @step("Build Image")
    def _build_image(self, context_tar_filepath: str):
        # Note: build command and environment are different from when
        # build runs on the press server.
        command = self._get_build_command()
        environment = self._get_build_environment()
        result = self._run(
            command=command,
            environment=environment,
            input_filepath=context_tar_filepath,
        )
        self.output["build"] = []
        self._publish_docker_build_output(result)
        return {"output": self.output["build"]}

    def _get_build_command(self) -> str:
        command = f"docker buildx build --platform {self.platform}"

        if self.build_token:
            with tempfile.NamedTemporaryFile(
                delete=False,
                mode="w",
                prefix="buildtoken-secret-",
            ) as tmp:
                tmp.write(self.build_token)
                os.chmod(tmp.name, 0o600)
                self.secret_path = tmp.name

            command = f"{command} --secret id=build_token,src={self.secret_path}"

        command = f"{command} -t {self._get_image_name()}"

        if self.no_cache:
            command = f"{command} --no-cache"

        return f"{command} - "

    def _get_build_environment(self) -> dict:
        environment = os.environ.copy()
        environment.update(
            {
                "DOCKER_BUILDKIT": "1",
                "BUILDKIT_PROGRESS": "plain",
                "PROGRESS_NO_TRUNC": "1",
            }
        )
        return environment

    def _publish_docker_build_output(self, result):
        for line in result:
            self.output["build"].append(line)
            self._publish_throttled_output(False)
        self._publish_throttled_output(True)

    def _wait_for_registry_recovery(self):
        """Wait for registry to recover after restart"""
        time.sleep(60)

    def registry_auth(self):
        return resolve_registry(self.registry, os.path.dirname(self.config_file))

    @step("Push Docker Image")
    def _push_docker_image(self):
        max_retries = 3
        registry, client = _registry_push_client(self)

        for attempt in range(max_retries):
            self.output["push"].append({"id": "Retry", "output": "", "status": f"Success {attempt}"})
            stage = PushStage.HEALTH_BEFORE
            try:
                if not is_registry_healthy(registry["url"], registry["username"], registry["password"]):
                    raise RegistryDownException("Registry is currently down")

                stage = PushStage.PUSH
                self._push_image(client, registry)

                stage = PushStage.HEALTH_AFTER
                if not is_registry_healthy(registry["url"], registry["username"], registry["password"]):
                    raise RegistryDownException("Registry became unhealthy after push")

                return self.output["push"]

            except RegistryDownException:
                if attempt == max_retries - 1:
                    _fail_registry_push(self, stage)
                self._wait_for_registry_recovery()
            except RegistryPushFailure:
                raise
            except Exception as exc:
                _fail_registry_push(self, stage, exc=exc)

        return None

    def _push_image(self, client, registry):
        _push_registry_image(self, client, registry)

    def _publish_throttled_output(self, flush: bool):
        if flush:
            self.publish_data(self.output)
            return

        now = datetime.now()
        if (now - self.last_published).total_seconds() <= 1:
            return

        self.last_published = now
        self.publish_data(self.output)

    def _get_image_name(self):
        return f"{self.image_repository}:{self.image_tag}"

    def _run(
        self,
        command: str,
        environment: dict,
        input_filepath: str,
    ):
        with open(input_filepath, "rb") as input_file:
            process = Popen(
                shlex.split(command),
                stdin=input_file,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                env=environment,
                universal_newlines=True,
            )

        yield from process.stdout

        process.stdout.close()
        input_file.close()

        return_code = process.wait()
        self._publish_throttled_output(True)

        self.build_failed = return_code != 0
        self.data.update({"build_failed": self.build_failed})

        if self.secret_path:
            os.remove(self.secret_path)

    @step("Cleanup Context")
    def _cleanup_context(self, context_tar_filepath: str):
        if os.path.exists(self.build_directory):
            shutil.rmtree(self.build_directory, ignore_errors=True)

        if os.path.exists(context_tar_filepath):
            os.remove(context_tar_filepath)

        return {"cleanup": True}


class PatchImageBuilder(Base, JobMixin):
    def __init__(
        self,
        base_image: str,
        image_repository: str,
        image_tag: str,
        no_push: bool,
        registry: dict,
        patch_build_app_instructions: list[PatchBuildAppInfo],
        build_name: str,
    ) -> None:
        super().__init__()
        self._job_context = JobContext()
        self.base_image = base_image
        self.image_repository = image_repository
        self.image_tag = image_tag
        self.no_push = no_push
        self.registry = registry_reference(registry)
        self.patch_build_app_instructions = patch_build_app_instructions
        self.container_name = f"patch-build-{build_name}"
        self.output: Output = {"build": [], "push": []}
        self.last_published = datetime.now()

    def _get_image_name(self) -> str:
        return f"{self.image_repository}:{self.image_tag}"

    @job("Run Patch Build")
    def run_patch_build(self):
        try:
            self._start_base_container()
            self._pull_app_updates()
            self._commit_patch_image()
            if not self.no_push:
                self._push_patch_image()
        finally:
            self._cleanup_container()
        return self.data

    @step("Start Base Container")
    def _start_base_container(self):
        """Docker login and pull base image"""
        self.docker_login(resolve_registry(self.registry, os.getcwd()))
        self.execute(f"docker pull {self.base_image}")
        self.execute(f"docker run -d --name {self.container_name} {self.base_image} tail -f /dev/null")

    @step("Pull App Updates")
    def _pull_app_updates(self):
        for patch_build_app_info in self.patch_build_app_instructions:
            self._pull_app(patch_build_app_info)
        self._publish_throttled_output(True)
        return self.output["build"]

    def _pull_app(self, patch_build_app_info: PatchBuildAppInfo):
        app = patch_build_app_info["app"]
        url = patch_build_app_info["url"]
        new_hash = patch_build_app_info["hash"]
        app_path = f"/home/frappe/frappe-bench/apps/{app}"
        old_hash = self._docker_exec(f"git -C {app_path} rev-parse HEAD", publish=False).strip()
        self._docker_exec(f"git -C {app_path} fetch --depth 1 {url} {new_hash}")
        self._docker_exec(f"git -C {app_path} reset --hard HEAD")
        self._docker_exec(f"git -C {app_path} clean -fd")
        self._docker_exec(f"git -C {app_path} checkout {new_hash}")

        if self._has_dependency_changes(app_path, old_hash, new_hash):
            self._reinstall_app_deps(app)

        if self._has_ui_changes(app_path, old_hash, new_hash):
            self._bench_build_app(app)

    def _has_ui_changes(self, app_path, old_hash, new_hash) -> bool:
        """If the two commits have UI changes"""
        out = self._docker_exec(
            f"git -C {app_path} diff --name-only {old_hash} {new_hash} -- '*.vue' '*.js' '*.jsx'",
            publish=False,
        )
        return bool(out.strip())

    def _has_dependency_changes(self, app_path, old_hash, new_hash) -> bool:
        """If the two commits have python dependency changes"""
        out = self._docker_exec(
            f"git -C {app_path} diff --name-only {old_hash} {new_hash} -- requirements.txt pyproject.toml",
            publish=False,
        )
        return bool(out.strip())

    def _reinstall_app_deps(self, app):
        pip = "/home/frappe/frappe-bench/env/bin/python -m pip"
        self._docker_exec(f"{pip} install -e /home/frappe/frappe-bench/apps/{app}")

    def _bench_build_app(self, app):
        self._docker_exec(f"cd /home/frappe/frappe-bench && bench build --app {app} --hard-link")

    def _docker_exec(self, command: str, publish: bool = True) -> str:
        """Execute a command inside the running container and return the output"""
        result = self.execute(f"docker exec {self.container_name} bash -c {shlex.quote(command)}")
        output = result.get("output", "") if isinstance(result, dict) else ""
        if publish:
            self.output["build"].append(output)
            self._publish_throttled_output(False)
        return output

    def _publish_throttled_output(self, flush: bool) -> None:
        if flush:
            self.publish_data(self.output)
            return

        now = datetime.now()
        if (now - self.last_published).total_seconds() <= 1:
            return

        self.last_published = now
        self.publish_data(self.output)

    @step("Commit Image")
    def _commit_patch_image(self):
        self.execute(
            f"docker commit --change='CMD [\"supervisord\"]' {self.container_name} {self._get_image_name()}"
        )

    def registry_auth(self):
        return resolve_registry(self.registry, os.getcwd())

    @step("Push Docker Image")
    def _push_patch_image(self):
        registry, client = _registry_push_client(self)
        _push_registry_image(self, client, registry)
        with contextlib.suppress(Exception):
            self._publish_throttled_output(True)
        return self.output["push"]

    def _cleanup_container(self):
        with contextlib.suppress(Exception):
            self.execute(f"docker rm -f {self.container_name}")


def _registry_push_client(builder):
    try:
        registry = builder.registry_auth()
    except Exception:
        _fail_registry_push(builder, PushStage.CREDENTIAL)
    try:
        return registry, docker.from_env(environment=os.environ.copy(), timeout=5 * 60)
    except Exception as exc:
        _fail_registry_push(builder, PushStage.ENGINE, exc=exc)


def _push_classification(http_status, message):
    if http_status is not None:
        return "http_4xx" if http_status < 500 else "http_5xx"
    if re.search(r"\b(?:timeout|timed out|deadline exceeded)\b", message, re.I):
        return "timeout"
    if re.search(r"\b(?:connection reset|broken pipe)\b", message, re.I):
        return "connection_reset"
    if re.search(r"\bunexpected EOF\b", message, re.I):
        return "unexpected_eof"
    return "unknown"


def _push_http_status(exc, fields, message):
    response = getattr(exc, "response", None)
    values = (getattr(response, "status_code", None), fields.get("code"), fields.get("statusCode"))
    http_status = next((n for n in values if type(n) is int and 400 <= n <= 599), None)
    if http_status is not None:
        return http_status
    match = re.search(r"\b(?:HTTP(?:/\d(?:\.\d)?)?|status(?: code)?:?)\s+([45]\d{2})\b", message, re.I)
    return int(match[1]) if match else None


def _push_diagnostic(stage, exc, event):
    detail = event.get("errorDetail") if event else getattr(exc, "explanation", None)
    fields = detail if isinstance(detail, dict) else {}
    message = fields.get("message") or detail
    if event:
        message = " ".join(text[:32768] for text in (message, event.get("error")) if isinstance(text, str))
    if not isinstance(message, str):
        message = str(exc) if exc is not None else ""
    message = message[:65536]
    http_status = _push_http_status(exc, fields, message)
    classification = _push_classification(http_status, message)
    if classification == "unknown":
        if isinstance(exc, (TimeoutError, requests.exceptions.Timeout)):
            classification = "timeout"
        elif isinstance(exc, ConnectionResetError) or getattr(exc, "errno", None) == errno.ECONNRESET:
            classification = "connection_reset"
        elif isinstance(exc, EOFError):
            classification = "unexpected_eof"
    return {"stage": stage.value, "http_status": http_status, "classification": classification}


def _fail_registry_push(builder, stage, *, exc=None, event=None):
    diagnostic = _push_diagnostic(stage, exc, event)
    builder.output["push"].append({"error": "Docker image push failed", "push_failure": diagnostic})
    # A failed progress update cannot replace the classified Docker failure.
    with contextlib.suppress(Exception):
        builder._publish_throttled_output(True)
    raise RegistryPushFailure(diagnostic) from None


PUSH_LAYER_STATES = {"Preparing", "Waiting", "Pushing", "Pushed", "Layer already exists", "Mounted"}


def _push_progress(line, layers):
    layer, status = line.get("id"), line.get("status")
    if not isinstance(layer, str) or not re.fullmatch(r"(?:[0-9a-f]{12}|[0-9a-f]{64})", layer):
        return None
    if not isinstance(status, str) or status not in PUSH_LAYER_STATES:
        return None
    if layer not in layers:
        layers[layer] = f"layer-{len(layers) + 1}"
    return {"id": layers[layer], "status": status}


def _push_registry_image(builder, client, registry):
    destination, slash, _ = builder.image_repository.partition("/")
    if not slash or destination != registry["url"].split("://")[-1].rstrip("/"):
        _fail_registry_push(builder, PushStage.PUSH)
    auth = {
        "username": registry["username"],
        "password": registry["password"],
        "serveraddress": registry["url"],
    }
    layers = {}
    try:
        for line in client.images.push(
            builder.image_repository, builder.image_tag, stream=True, decode=True, auth_config=auth
        ):
            if not isinstance(line, dict):
                _fail_registry_push(builder, PushStage.PUSH)
            if line.get("error") or line.get("errorDetail"):
                _fail_registry_push(builder, PushStage.PUSH, event=line)
            if progress := _push_progress(line, layers):
                builder.output["push"].append(progress)
                with contextlib.suppress(Exception):
                    builder._publish_throttled_output(False)
    except RegistryPushFailure:
        raise
    except Exception as exc:
        _fail_registry_push(builder, PushStage.PUSH, exc=exc)


def get_clone_directory():
    path = os.path.join(os.getcwd(), ".clones")
    if not os.path.exists(path):
        os.makedirs(path)
    return path


def get_builds_directory():
    path = os.path.join(os.getcwd(), ".docker-builds")
    if not os.path.exists(path):
        os.makedirs(path)
    return path


def cleanup_parital_clones(clone_path: str):
    """Cleanup partially clone repositories which might behave as cache and cause build failures"""
    shutil.rmtree(clone_path, ignore_errors=True)
