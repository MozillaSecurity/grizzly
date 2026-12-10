# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at http://mozilla.org/MPL/2.0/.
from __future__ import annotations

import json
from dataclasses import dataclass, field
from logging import getLogger
from pathlib import Path
from posixpath import normpath, split
from shutil import copyfile, copytree, move, rmtree
from tempfile import NamedTemporaryFile, mkdtemp
from time import time
from typing import TYPE_CHECKING, Any

from ..target import AssetManager
from .utils import grz_tmp, package_version

if TYPE_CHECKING:
    from collections.abc import Generator, Sequence

__author__ = "Tyson Smith"
__credits__ = ["Tyson Smith"]


DEFAULT_ASSETS = "_assets_"
LOG = getLogger(__name__)
GRZ_VERSION = package_version("grizzly-framework")
TEST_INFO = "test_info.json"


class TestCaseLoadFailure(Exception):
    """Raised when loading a TestCase fails"""


class TestFileExists(Exception):
    """Raised when adding a TestFile to a TestCase that has an existing
    TestFile with the same name or a conflicting path"""


def _check_str_map(name: str, value: object) -> None:
    """Check that loaded test info data is a mapping of str to str.

    Args:
        name: Name of the entry, used in the error message.
        value: Data to check.

    Returns:
        None
    """
    if not isinstance(value, dict) or not all(
        isinstance(k, str) and isinstance(v, str) for k, v in value.items()
    ):
        raise TestCaseLoadFailure(f"'{name}' contains invalid entry")


@dataclass(eq=False, frozen=True, slots=True)
class TestFileMap:
    optional: dict[str, Path] = field(default_factory=dict)
    required: dict[str, Path] = field(default_factory=dict)

    def items(self) -> Generator[tuple[str, Path]]:
        """URLs and files of all entries, required entries first.

        Args:
            None

        Yields:
            URL and file of each entry.
        """
        yield from self.required.items()
        yield from self.optional.items()


class TestCase:
    __slots__ = (
        "_files",
        "_in_place",
        "_root",
        "adapter_name",
        "assets",
        "assets_path",
        "duration",
        "entry_point",
        "env_vars",
        "hang",
        "https",
        "input_fname",
        "timestamp",
        "version",
    )

    def __init__(
        self,
        entry_point: str,
        adapter_name: str,
        data_path: Path | None = None,
        input_fname: str | None = None,
        timestamp: float | None = None,
    ) -> None:
        assert entry_point
        self.adapter_name = adapter_name
        self.assets: dict[str, str] = {}
        self.assets_path: Path | None = None
        self.duration: float | None = None
        self.env_vars: dict[str, str] = {}
        self.hang: bool = False
        self.https: bool = False
        # file that was used to create the test case
        self.input_fname = input_fname
        self.entry_point = self.sanitize_path(entry_point)
        self.timestamp = time() if timestamp is None else timestamp
        self.version: str = GRZ_VERSION
        self._files = TestFileMap()
        if data_path is not None:
            self._root = data_path
            self._in_place: bool = True
        else:
            self._root = Path(mkdtemp(prefix="testcase_", dir=grz_tmp("storage")))
            self._in_place = False

    def __contains__(self, item: str) -> bool:
        """Scan TestCase contents for a URL.

        Args:
            item: URL.

        Returns:
            URL found in contents.
        """
        return item in self._files.required or item in self._files.optional

    def __getitem__(self, key: str) -> Path:
        """Lookup file path by URL.

        Args:
            key: URL.

        Returns:
            Test file.
        """
        if key in self._files.required:
            return self._files.required[key]
        return self._files.optional[key]

    def __enter__(self) -> TestCase:
        return self

    def __exit__(self, *exc: object) -> None:
        self.cleanup()

    def __iter__(self) -> Generator[str]:
        """TestCase contents.

        Args:
            None

        Yields:
            URLs of contents.
        """
        yield from self._files.required
        yield from self._files.optional

    def __len__(self) -> int:
        """Number files in TestCase.

        Args:
            None

        Returns:
            Number files in TestCase.
        """
        return len(self._files.optional) + len(self._files.required)

    def add_from_bytes(
        self, data: bytes, file_name: str, required: bool = False
    ) -> None:
        """Create a file and add it to the TestCase.

        Args:
            data: Data to write to file.
            file_name: Used as file path on disk and URI. Relative to wwwroot.
            required: Indicates whether the file must be served.

        Returns:
            None
        """
        with NamedTemporaryFile(
            delete=False, dir=grz_tmp("storage"), mode="w+b"
        ) as in_fp:
            in_fp.write(data)
            data_file = Path(in_fp.name)

        try:
            self.add_from_file(
                data_file, file_name=file_name, required=required, copy=False
            )
        finally:
            # the temporary file should have been moved to the data path of the TestCase
            # unless an exception occurred so remove it if needed
            data_file.unlink(missing_ok=True)

    def add_from_file(
        self,
        src_file: str | Path,
        file_name: str | None = None,
        required: bool = False,
        copy: bool = False,
    ) -> None:
        """Add a file to the TestCase. Copy or move an existing file if needed.

        Args:
            src_file: Path to existing file to use.
            file_name: Used as file path on disk and URI. Relative to wwwroot.
                       If file_name is not given the name of the src_file
                       will be used.
            required: Indicates whether the file must be served. Typically this
                      is only used for the entry point.
            copy: Copy existing file data. Existing data is moved by default.

        Returns:
            None
        """
        src_file = Path(src_file)
        url_path = self.sanitize_path(src_file.name if file_name is None else file_name)
        if url_path in self:
            raise TestFileExists(f"'{url_path}' exists in test")

        dst_file = self._root / url_path
        resolved_dst = dst_file.resolve()
        # don't move/copy data is already in place
        if src_file.resolve() != resolved_dst:
            assert not self._in_place
            # verify destination is within the TestCase root (handles symlinks)
            if not resolved_dst.is_relative_to(self._root.resolve()):
                raise ValueError(f"invalid path '{url_path}'")
            # verify destination is not a directory and has no files as parents
            if dst_file.is_dir() or any(
                (self._root / parent).is_file() for parent in Path(url_path).parents
            ):
                raise TestFileExists(f"'{url_path}' conflicts with existing path")
            dst_file.parent.mkdir(parents=True, exist_ok=True)
            if copy:
                copyfile(src_file, dst_file)
            else:
                move(src_file, dst_file)

        # entry_point is always 'required'
        if required or url_path == self.entry_point:
            self._files.required[url_path] = dst_file
        else:
            self._files.optional[url_path] = dst_file

    def cleanup(self) -> None:
        """Remove all the test files.

        Args:
            None

        Returns:
            None
        """
        if not self._in_place:
            rmtree(self._root, ignore_errors=True)

    def clear_optional(self) -> None:
        """Clear optional files. This does not remove data from the file system.

        Args:
            None

        Returns:
            None
        """
        self._files.optional.clear()

    def clone(self) -> TestCase:
        """Make a copy of the TestCase.

        Args:
            None

        Returns:
            A copy of the TestCase instance.
        """
        result = type(self)(
            self.entry_point,
            self.adapter_name,
            input_fname=self.input_fname,
            timestamp=self.timestamp,
        )
        result.assets = dict(self.assets)
        if result.assets:
            assert self.assets_path
            try:
                # copy asset data from test case
                result.assets_path = result.root / self.assets_path.relative_to(
                    self.root
                )
                copytree(self.assets_path, result.assets_path)
            except ValueError:
                # asset data is not part of the test case
                result.assets_path = self.assets_path
        result.duration = self.duration
        result.env_vars = dict(self.env_vars)
        result.hang = self.hang
        result.https = self.https
        # copy test data files
        for file_name, data_file in self._files.required.items():
            result.add_from_file(
                data_file, file_name=file_name, required=True, copy=True
            )
        for file_name, data_file in self._files.optional.items():
            result.add_from_file(data_file, file_name=file_name, copy=True)
        return result

    @property
    def data_size(self) -> int:
        """Total amount of data used (in bytes) by the files in the TestCase.

        Args:
            None

        Returns:
            Total size of the TestCase in bytes.
        """
        return sum(data_file.stat().st_size for _, data_file in self._files.items())

    def dump(self, dst_path: Path, include_details: bool = False) -> None:
        """Write all the test case data to the filesystem.

        Args:
            dst_path: Path to directory to output data.
            include_details: Output test info file.

        Returns:
            None
        """
        # save test files to dst_path
        for src_url, src_file in self._files.items():
            dst_file = dst_path / src_url
            dst_file.parent.mkdir(parents=True, exist_ok=True)
            copyfile(src_file, dst_file)
        # save test case files and meta data including:
        # adapter used, input file, environment info and files
        if include_details:
            info = {
                "https": self.https,
                "target": self.entry_point,
            }
            if self.adapter_name:
                info["adapter"] = self.adapter_name
            if self.duration is not None:
                info["duration"] = round(self.duration, 1)
            if self.env_vars:
                info["env"] = self.env_vars
            if self.hang:
                info["hang"] = self.hang
            if self.input_fname:
                info["input"] = self.input_fname
            if self.timestamp:
                info["timestamp"] = self.timestamp
            if self.version:
                info["version"] = self.version
            # save target assets and update meta data
            if self.assets:
                assert isinstance(self.assets_path, Path)
                info["assets"] = self.assets
                info["assets_path"] = DEFAULT_ASSETS
                copytree(self.assets_path, dst_path / DEFAULT_ASSETS)
            with (dst_path / TEST_INFO).open("w") as out_fp:
                json.dump(info, out_fp, indent=2, sort_keys=True)

    @staticmethod
    def _find_entry_point(path: Path) -> Path:
        """Locate potential entry point.

        Args:
            path: Directory to scan.

        Returns:
            Entry point.
        """
        entry_point = None
        for entry in path.iterdir():
            if entry.suffix.lower() in (".htm", ".html"):
                if entry_point is not None:
                    raise TestCaseLoadFailure("Ambiguous entry point")
                entry_point = entry
        if entry_point is None:
            raise TestCaseLoadFailure("Could not determine entry point")
        return entry_point

    @classmethod
    def load(
        cls, path: Path, entry_point: Path | None = None, catalog: bool = False
    ) -> TestCase:
        """Load a TestCase.

        Args:
            path: Path can be:
                - A single file to be used as a test case.
                - A directory containing the test case data.
            entry_point: File to use as entry point.
            catalog: Scan contents of TestCase.root and track files.
                Untracked files will be missed when using clone() or dump().
                Only the entry point will be marked as 'required'.

        Returns:
            A TestCase.
        """
        # load test case info
        entry_point, info = cls.load_meta(path, entry_point=entry_point)
        # create test case
        test = cls(
            entry_point.relative_to(entry_point.parent).as_posix(),
            info.get("adapter", "unknown"),
            data_path=entry_point.parent,
            input_fname=info.get("input"),
            timestamp=info.get("timestamp", 0),
        )
        test.assets = info.get("assets", {})
        test.duration = info.get("duration")
        test.env_vars = info.get("env", {})
        test.hang = info.get("hang", False)
        test.https = info.get("https", False)
        test.version = info.get("version", "unknown")
        # sanity check assets data
        _check_str_map("assets", test.assets)
        if test.assets:
            assets_path = info.get("assets_path")
            if not assets_path or not (test.root / assets_path).is_dir():
                LOG.warning("Could not find assets in test case")
                test.assets = {}
            else:
                test.assets_path = test.root / assets_path
        # sanity check environment variable data
        _check_str_map("env", test.env_vars)
        # add contents of directory to test case 'contents' (excluding assets)
        # data is not copied/moved because it is already in place
        if catalog and path.is_dir():
            # NOTE: only entry point will be marked as 'required'
            for entry in test.root.rglob("*"):
                if (
                    not entry.is_dir()
                    and test.assets_path not in entry.parents
                    and entry.name != TEST_INFO
                ):
                    test.add_from_file(
                        entry, file_name=entry.relative_to(test.root).as_posix()
                    )
        else:
            # add entry point
            test.add_from_file(entry_point, required=True)
        return test

    @classmethod
    def load_meta(
        cls, path: Path, entry_point: Path | None = None
    ) -> tuple[Path, dict[str, Any]]:
        """Process and sanitize TestCase meta data.

        Args:
            path: Directory containing test info file.
            entry_point: See TestCase.load().

        Returns:
            Test case entry point and loaded test info.
        """
        # load test case info if available
        if path.is_dir():
            try:
                info = cls.read_info(path)
            except TestCaseLoadFailure as exc:
                LOG.info(exc)
                info = {}
            if entry_point is not None:
                info["target"] = entry_point.name
            elif info:
                entry_point = path / info["target"]
            else:
                # attempt to determine entry point
                entry_point = cls._find_entry_point(path)
            if path not in entry_point.parents:
                raise TestCaseLoadFailure("Entry point must be in root of given path")
        else:
            # single file test case
            entry_point = path
            info = {}

        if not entry_point.exists():
            raise TestCaseLoadFailure(f"Missing or invalid TestCase '{path}'")

        return (entry_point, info)

    @property
    def optional(self) -> Generator[str]:
        """Get file paths of optional files.

        Args:
            None

        Yields:
            File path of each optional file.
        """
        yield from self._files.optional

    @staticmethod
    def read_info(path: Path) -> dict[str, Any]:
        """Attempt to load test info.

        Args:
            path: Directory containing test info file.

        Returns:
            Test info.
        """
        try:
            with (path / TEST_INFO).open("r") as in_fp:
                info = json.load(in_fp)
        except FileNotFoundError:
            return {}
        except ValueError:
            raise TestCaseLoadFailure(f"Invalid '{TEST_INFO}'") from None
        if not isinstance(info, dict):
            raise TestCaseLoadFailure(f"Invalid '{TEST_INFO}'")
        if not isinstance(info.get("target"), str):
            raise TestCaseLoadFailure(f"Invalid 'target' entry in '{TEST_INFO}'")
        return info

    @property
    def required(self) -> Generator[str]:
        """Get file paths of required files.

        Args:
            None

        Yields:
            File path of each file.
        """
        yield from self._files.required

    @property
    def root(self) -> Path:
        """Location test data is stored on disk. This is intended to be used as wwwroot.

        Args:
            None

        Returns:
            Directory containing test case files.
        """
        return self._root

    @staticmethod
    def sanitize_path(path: str) -> str:
        """Sanitize given path for use as a URI path.

        Args:
            path: Path to sanitize. Must be relative to wwwroot.

        Returns:
            Sanitized path.
        """
        original = path
        # use forward slashes as separators before validating (Windows style paths)
        path = path.replace("\\", "/")
        # check for missing filename or path containing drive letter (Windows)
        if split(path)[-1] in ("", ".", "..") or ":" in path:
            raise ValueError(f"invalid path '{original}'")
        # normalize path
        path = normpath(path)
        # check normalized path does not resolve to location outside of '.'
        if path == ".." or path.startswith("../"):
            raise ValueError(f"invalid path '{original}'")
        return path.lstrip("/")


def load_testcases(
    paths: Sequence[Path],
    catalog: bool = False,
    entry_point: Path | None = None,
) -> tuple[list[TestCase], AssetManager | None, dict[str, str] | None]:
    """Load TestCases.

    Args:
        paths: Testcases to load.
        catalog: See TestCase.load().
        entry_point: See TestCase.load().

    Returns:
        Loaded TestCases, AssetManager and environment variables.
    """
    LOG.debug("loading the TestCases")
    tests: list[TestCase] = []
    for entry in paths:
        try:
            tests.append(TestCase.load(entry, catalog=catalog, entry_point=entry_point))
        except TestCaseLoadFailure as exc:  # noqa: PERF203
            LOG.warning("Failed to load: '%s' (%s)", entry, exc)
    if not tests:
        raise TestCaseLoadFailure("Failed to load TestCases")
    # load and remove assets and environment variables from test cases
    asset_mgr = None
    env_vars = None
    for test in tests:
        if asset_mgr is None and test.assets and test.assets_path:
            asset_mgr = AssetManager.load(test.assets, test.assets_path)
        if not env_vars and test.env_vars:
            env_vars = dict(test.env_vars)
        test.env_vars.clear()
        test.assets.clear()
        test.assets_path = None
    LOG.debug(
        "loaded TestCase(s): %d, assets: %s, env vars: %s",
        len(tests),
        asset_mgr is not None,
        env_vars is not None,
    )
    return tests, asset_mgr, env_vars
