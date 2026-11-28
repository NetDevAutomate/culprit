"""What each platform's readers make of the kernel's own formats, on made-up input. These run anywhere."""
import struct

import pytest

from culprit import _linux, _macos, label
from culprit.readings import CpuTicks, Memory, Usage


def test_procargs_and_rusage_parsers_read_their_layouts():
    # Arrange: argc 2, the path padded to 8 bytes as macOS does, two arguments, then the environment
    raw = struct.pack("i", 2) + b"/bin/echo" + b"\0" * 7 + b"echo\0hello\0SECRET=1\0"
    counters = [0] * 18
    counters[0], counters[1], counters[7], counters[17] = 2_000_000_000, 1_000_000_000, 4096, 512
    # Act / Assert: the environment is never returned
    assert _macos.parse_procargs(raw) == ["echo", "hello"]
    assert _macos.parse_rusage(b"\0" * 16 + struct.pack("18Q", *counters)) == Usage(3.0, 4096, 512)


def test_an_empty_first_argument_is_an_argument_and_not_padding():
    # Arrange: what macOS 27 returned for `sleep` started as ["", "30"] with SECRET_ENV set
    raw = b"\x02\x00\x00\x00/bin/sleep" + b"\0" * 7 + b"30\0SECRET_ENV=hunter2\0"
    # Act / Assert: the empty argument is counted, so the environment is not reached
    assert _macos.parse_procargs(raw) == ["", "30"]
    assert _macos.parse_procargs(struct.pack("i", 1) + b"/bin/sleep" + b"\0" * 7 + b"SECRET_ENV=hunter2\0") == [""]


def test_padding_that_is_not_the_known_layout_reads_as_unknown():
    # Arrange: fewer NULs after the path than an 8-byte boundary needs
    raw = struct.pack("i", 2) + b"/bin/echo\0\0\0echo\0hello\0SECRET=1\0"
    # Act / Assert
    assert _macos.parse_procargs(raw) is None


def test_a_reading_that_fills_its_buffer_is_asked_for_again_with_room():
    # Arrange: a 20-byte record, and a kernel that hands back as much of it as fits
    record = struct.pack("i", 1) + b"/bin/echo\0\0\0echo\0"
    asked = []

    def read(length):
        asked.append(length)
        return record[:length]

    # Act / Assert: 8 bytes came back full, so they may be a piece; 64 left room, so that is all of it
    assert _macos.read_whole(read, (8, 64)) == record
    assert asked == [8, 64]


def test_a_reading_that_still_fills_the_largest_buffer_is_unknown_not_a_guess():
    # a full buffer cannot be told from a cut one, and a cut one starts part-way into the environment
    assert _macos.read_whole(lambda length: b"x" * length, (8, 64)) is None


def test_a_reading_the_kernel_refuses_is_not_asked_for_again():
    asked = []
    assert _macos.read_whole(lambda length: asked.append(length), (8, 64)) is None
    assert asked == [8]


def test_stat_is_read_past_a_name_holding_spaces_and_brackets():
    # Arrange: the name is whatever the program set, so only the last bracket ends it
    raw = b"4242 (tmux: server (1)) S 77 4242 4242 0 -1 4194304 500 0 0 0 250 50 0 0 20 0 1 0 12345 1 2\n"
    # Act / Assert: the name, the parent, and user plus kernel time in clock ticks
    assert _linux.parse_stat(raw) == ("tmux: server (1)", 77, 300)


def test_a_stat_cut_short_is_unreadable_not_a_guess():
    assert _linux.parse_stat(b"") is None
    assert _linux.parse_stat(b"4242 (sh") is None
    assert _linux.parse_stat(b"4242 (sh) S 77") is None


def test_a_command_line_is_split_on_nul_and_an_empty_one_is_none():
    assert _linux.parse_cmdline(b"git\0-C\0/h/me/repo\0status\0") == ["git", "-C", "/h/me/repo", "status"]
    assert _linux.parse_cmdline(b"sh\0-c\0\0x\0") == ["sh", "-c", "", "x"]             # an empty argument is kept
    # a rewritten title is one run of text, padded: split on its spaces so each word can be redacted
    assert _linux.parse_cmdline(b"/usr/bin/worker --token private-value\0\0\0") == ["/usr/bin/worker", "--token", "private-value"]
    assert _linux.parse_cmdline(b"") is None                                           # a kernel thread, or a zombie


def test_footprint_is_private_memory_in_ram_and_in_swap():
    # Arrange
    status = (b"Name:\tnode\nVmRSS:\t  900000 kB\nRssAnon:\t  700000 kB\nRssFile:\t  150000 kB\n"
              b"RssShmem:\t   50000 kB\nVmSwap:\t  300000 kB\n")
    # Act / Assert: mapped files and shared memory are left out, since many processes share them
    assert _linux.parse_footprint(status) == (700000 + 300000) * 1024
    # an older kernel does not split resident memory, so all of it counts
    assert _linux.parse_footprint(b"VmRSS:\t     100 kB\nVmSwap:\t      20 kB\n") == 120 * 1024
    # a kernel thread has no memory of its own: it is not a program
    assert _linux.parse_footprint(b"Name:\tkworker/0:1\nState:\tI (idle)\n") is None


def test_bytes_written_leave_out_what_was_deleted_before_it_reached_the_disk():
    io = b"rchar: 9\nwchar: 9000\nread_bytes: 4096\nwrite_bytes: 8192\ncancelled_write_bytes: 4096\n"
    assert _linux.parse_written(io) == 4096
    # a process that deleted what others wrote reads below zero; 20 more bytes still show as 20 more
    before = _linux.parse_written(b"write_bytes: 10\ncancelled_write_bytes: 50\n")
    after = _linux.parse_written(b"write_bytes: 30\ncancelled_write_bytes: 50\n")
    assert (before, after, after - before) == (-40, -20, 20)


def test_the_cpu_line_counts_interrupts_as_kernel_time_and_waiting_for_io_as_idle():
    # Arrange: user nice system idle iowait irq softirq steal guest guest_nice
    raw = b"cpu  100 20 30 1000 50 4 6 0 0 0\ncpu0 50 10 15 500 25 2 3 0 0 0\n"
    # Act / Assert
    assert _linux.parse_cpu(raw) == CpuTicks(user=120, system=40, idle=1050)
    # a line that is not what it should be gives no reading, not a wrong one or a crash
    assert _linux.parse_cpu(b"cpu  100 20 thirty 1000\n") == CpuTicks(user=0, system=0, idle=0)


def test_memory_is_what_can_be_used_not_what_is_empty():
    # Arrange: nearly all "free" memory on Linux is cache the kernel hands back when asked
    meminfo = (b"MemTotal:       64092432 kB\nMemFree:          710284 kB\nMemAvailable:   50598676 kB\n"
               b"SwapTotal:       8388608 kB\nSwapFree:        6291456 kB\nZswap:           1048576 kB\n"
               b"Zswapped:        3145728 kB\n")
    # Act: one zram device holding 1 GB in half a GB of RAM
    memory = _linux.parse_memory(meminfo, pressure=1, zram=[(2**30, 2**29)])
    # Assert
    assert memory == Memory(free_gb=48.3, compressed_gb=1.5, stored_gb=4.0, swap_used_gb=2.0, swap_total_gb=8.0,
                            pressure=1)


def test_a_zram_device_reports_what_it_holds_and_the_ram_it_uses():
    # orig_data_size compr_data_size mem_used_total mem_limit mem_used_max same_pages pages_compacted ...
    assert _linux.parse_zram(b"1073741824 268435456 536870912 0 536870912 0 0 0 0\n") == (1073741824, 536870912)
    assert _linux.parse_zram(b"") is None
    assert _linux.parse_zram(b"not three numbers at all") is None


def test_pressure_is_given_on_the_scale_macos_uses():
    line = "some avg10={:.2f} avg60=0.00 avg300=0.00 total=0\nfull avg10={:.2f} avg60=0.00 avg300=0.00 total=0\n"
    assert _linux.parse_pressure(line.format(0.0, 0.0).encode()) == 1
    assert _linux.parse_pressure(line.format(12.5, 3.0).encode()) == 2    # some task waited for memory
    assert _linux.parse_pressure(line.format(60.0, 30.0).encode()) == 4   # every task waited at once
    assert _linux.parse_pressure(None) == 0                               # this kernel keeps no figures
    assert _linux.parse_pressure(b"not what was expected") == 0


def test_a_process_that_cannot_be_followed_is_named_by_the_kernels_short_name():
    assert _linux.parse_name(["/usr/sbin/sshd", "-D"], "sshd") == "sshd"
    assert _linux.parse_name(["postgres:", "18/main:", "writer"], "postgres") == "postgres"
    assert _linux.parse_name(None, "kworker/0:1") is None  # no command line: a kernel thread, or gone


def test_a_name_the_process_chose_for_itself_cannot_carry_a_secret_out():
    # Arrange: a title rewritten to hold a token, and a short name set to one
    words = _linux.parse_cmdline(b"/usr/bin/worker --token private-value\0")
    # Act
    name = _linux.parse_name(words, "worker")
    # Assert: the program is the kernel's name for it, and the line that is printed hides the value
    assert name == "worker" and label.program(name) == "worker"
    assert label.describe(name, words, home="/h/me") == f"worker --token {label.HIDDEN}"
    assert _linux.parse_name(["token=abc123"], "token=abc123") == f"token={label.HIDDEN}"
    # a first word made to look like a path is not believed, with a space in it or without
    assert _linux.parse_name(["/opt/x --token private-value", "run"], "x") == "x"
    assert _linux.parse_name(["/x/PLANTEDSECRETabc123xyz", "run"], "worker") == "worker"


HEX = "649842f172bad75b0229245294ab05d72191ae7069588a1419dd08c259f71e80"  # a container's id, 64 hex digits
POD = "pod3f1c8a52_7b1e_4c2a_9d0e_5a6b7c8d9e0f"


def test_a_cgroup_file_gives_the_path_the_process_is_filed_under():
    # cgroup v2 has one line
    assert _linux.parse_cgroup(b"0::/system.slice/ssh.service\n") == "/system.slice/ssh.service"
    assert _linux.parse_cgroup(b"0::/init.scope\n") == "/init.scope"
    assert _linux.parse_cgroup(b"0::/\n") == "/"
    # a path may hold a colon: only the first two end a field
    assert _linux.parse_cgroup(b"0::/user.slice/dbus-:1.2-org.x.service\n") == "/user.slice/dbus-:1.2-org.x.service"


def test_a_cgroup_v1_file_is_read_from_the_line_systemd_keeps():
    # Arrange: one line for each controller, systemd's own tree, and on a hybrid machine the v2 line too
    v1 = (b"12:memory:/user.slice/user-1000.slice\n11:cpu,cpuacct:/user.slice\n"
          b"1:name=systemd:/user.slice/user-1000.slice/session-3.scope\n")
    hybrid = b"5:pids:/system.slice/cron.service\n1:name=systemd:/system.slice/cron.service\n0::/system.slice/cron.service\n"
    # Act / Assert
    assert _linux.parse_cgroup(v1) == "/user.slice/user-1000.slice/session-3.scope"
    assert _linux.parse_cgroup(hybrid) == "/system.slice/cron.service"
    # with systemd's line gone, the v2 line is the one
    assert _linux.parse_cgroup(b"5:pids:/a\n0::/system.slice/cron.service\n") == "/system.slice/cron.service"
    # a machine with no systemd still files a container under each controller
    assert _linux.parse_cgroup(f"3:memory:/docker/{HEX}\n2:cpu:/docker/{HEX}\n".encode()) == f"/docker/{HEX}"


def test_a_cgroup_file_that_is_empty_or_not_one_is_unreadable():
    assert _linux.parse_cgroup(b"") is None
    assert _linux.parse_cgroup(b"not a cgroup file\n") is None
    assert _linux.parse_cgroup(b"0::relative/path\n") is None


@pytest.mark.parametrize("path, expected", [
    # a service, the system's or a user's, by its unit name
    ("/system.slice/ssh.service", "ssh.service"),
    ("/system.slice/system-getty.slice/getty@tty1.service", "getty@tty1.service"),
    ("/system.slice/system-postgresql.slice/postgresql@16-main.service", "postgresql@16-main.service"),
    ("/user.slice/user-1000.slice/user@1000.service/session.slice/org.gnome.Shell@wayland.service",
     "org.gnome.Shell@wayland.service"),
    ("/system.slice/docker.service", "docker.service"),  # the daemon, not a container
    # a desktop app, by the app's name: app[-launcher]-name-id.scope, or @id.service
    ("/user.slice/user-1000.slice/user@1000.service/app.slice/app-org.gnome.Terminal-4f2a91c3.scope", "org.gnome.Terminal"),
    ("/user.slice/user-1000.slice/user@1000.service/app.slice/app-gnome-firefox-12345.scope", "firefox"),
    ("/user.slice/user-1000.slice/user@1000.service/app.slice/app-flatpak-org.mozilla.firefox-3381.scope",
     "org.mozilla.firefox"),
    ("/user.slice/user-1000.slice/user@1000.service/app.slice/app-org.kde.konsole@0d3c4b5a6f7e.service", "org.kde.konsole"),
    ("/user.slice/user-1000.slice/user@1000.service/app.slice/app-gnome-org.gnome.Evolution\\x2dalarm\\x2dnotify@autostart.service",
     "org.gnome.Evolution-alarm-notify"),
    # a container, by what runs it and the first twelve digits of its id
    (f"/system.slice/docker-{HEX}.scope", "docker 649842f172ba"),
    (f"/docker/{HEX}", "docker 649842f172ba"),
    (f"/system.slice/docker-{HEX}.scope/system.slice/nginx.service", "docker 649842f172ba"),  # what is inside is the container's
    (f"/machine.slice/libpod-{HEX}.scope/container", "podman 649842f172ba"),
    (f"/user.slice/user-1000.slice/user@1000.service/user.slice/libpod-{HEX}.scope", "podman 649842f172ba"),
    (f"/machine.slice/libpod-conmon-{HEX}.scope", "podman 649842f172ba"),
    (f"/system.slice/crio-{HEX}.scope", "crio 649842f172ba"),
    (f"/system.slice/cri-containerd-{HEX}.scope", "containerd 649842f172ba"),
    (f"/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-{POD}.slice/cri-containerd-{HEX}.scope",
     "containerd 649842f172ba"),
    (f"/kubepods.slice/kubepods-besteffort.slice/kubepods-besteffort-{POD}.slice/crio-{HEX}.scope", "crio 649842f172ba"),
    (f"/kubepods/burstable/{POD.replace('_', '-')}/{HEX}", "container 649842f172ba"),
    (f"/system.slice/containerd.service/kubepods-burstable-{POD}.slice:cri-containerd:{HEX}", "containerd 649842f172ba"),
    # a name with a made-up part keeps its shape, so one sample's row is the next sample's row
    ("/user.slice/user-1000.slice/user@1000.service/app.slice/hc-hold-51675f08.service", "hc-hold-*.service"),
    ("/system.slice/backup-3f1c8a52-7b1e-4c2a-9d0e-5a6b7c8d9e0f.service", "backup-*.service"),
    ("/system.slice/snap.lxd.daemon.service", "snap.lxd.daemon.service"),
    ("/system.slice/php8.2-fpm.service", "php8.2-fpm.service"),  # a version is not a made-up part
])
def test_a_cgroup_path_names_the_unit_or_the_container(path, expected):
    assert _linux.parse_group(path) == expected


@pytest.mark.parametrize("path", [
    "/", "/init.scope", "/user.slice", "/system.slice",
    "/user.slice/user-1000.slice/session-3.scope",                               # a login: every program in it is its own
    "/user.slice/user-1000.slice/user@1000.service",                             # the user's systemd, not a unit of it
    "/user.slice/user-1000.slice/user@1000.service/init.scope",
    "/user.slice/user-1000.slice/user@1000.service/app.slice",
    "/user.slice/user-1000.slice/user@1000.service/session.slice",
    "/user.slice/user-1000.slice/user@1000.service/background.slice",
    # a name systemd-run made up says nothing: the program does
    "/system.slice/run-u1234.service",
    "/system.slice/run-r6a2f3b9c0d1e4f5a8b7c6d5e4f3a2b1c.service",
    "/user.slice/user-1000.slice/user@1000.service/app.slice/run-u87.service",
    "/user.slice/user-1000.slice/user@1000.service/app.slice/run-p4242-i4243.scope",
    "/user.slice/user-1000.slice/session-3.scope/run-4242.scope",
    # a terminal's tab: each program in it is its own
    "/user.slice/user-1000.slice/user@1000.service/app.slice/app-org.gnome.Terminal.slice/vte-spawn-3f1c8a52-7b1e-4c2a-9d0e-5a6b7c8d9e0f.scope",
    "", "relative/ssh.service", None,
])
def test_a_cgroup_path_that_names_nothing_gives_no_group(path):
    assert _linux.parse_group(path) is None


@pytest.mark.parametrize("unit", [
    "worker-token=PLANTEDsecret1.service",
    "PLANTEDSECRETabc123xyzPLANTED.service",
    "nightly.PLANTEDSECRETabc123xyzPLANTED.service",
    "nightly@PLANTEDSECRETabc123xyzPLANTED.service",
    "app-org.x.PLANTEDSECRETabc123xyzPLANTED-77.scope",
    "app-PLANTEDSECRETabc123xyzPLANTED@1.service",
    "x" * 300 + "PLANTED.service",
])
def test_a_unit_name_cannot_carry_a_secret_out(unit):
    # Arrange: whoever starts a unit chooses its name
    path = f"/user.slice/user-1000.slice/user@1000.service/app.slice/{unit}"
    # Act
    name = _linux.parse_group(path)
    # Assert
    assert name and "PLANTED" not in name and len(name) <= _linux.GROUP_WIDTH
    assert label.HIDDEN in name or len(unit) > 200


@pytest.mark.parametrize("exe, words, expected", [
    ("/bin/busybox", ["sleep", "300"], "busybox sleep"),
    ("/bin/busybox", ["/usr/bin/wget", "-q", "http://x"], "busybox wget"),
    ("/bin/busybox", ["-ash"], "busybox ash"),              # a login shell is marked with a dash
    ("/bin/busybox", ["["], "busybox ["),
    ("/usr/bin/toybox", ["ls", "-l"], "toybox ls"),
    ("/bin/busybox", ["busybox", "sh"], None),               # run by its own name: `busybox` says it already
    ("/bin/busybox", None, None),
    ("/bin/busybox", [""], None),
])
def test_a_busybox_applet_is_named_with_the_applet(exe, words, expected):
    assert _linux.parse_applet(exe, words) == expected


@pytest.mark.parametrize("words", [
    ["token=abc123"],
    ["PLANTEDSECRETabc123xyzPLANTED"],
    ["/x/PLANTEDSECRETabc123xyzPLANTED"],
    ["/opt/x --token private-value", "run"],
    ["sleep PLANTED"],
    ["Sleep"],
    ["averyveryverylongappletname"],
    ["sléep"],
    ["sleep\n"],
])
def test_a_first_word_that_is_not_a_plain_applet_name_is_not_believed(words):
    # the first word is whatever the process says it is: only a short plain word passes
    assert _linux.parse_applet("/bin/busybox", words) is None


def test_a_program_that_is_not_busybox_is_never_named_by_its_first_word():
    assert _linux.parse_applet("/usr/bin/python3.12", ["sleep", "300"]) is None
    assert _linux.parse_applet("/opt/busybox-tools/run", ["sleep"]) is None
    assert _linux.parse_applet("/bin/busybox.static", ["sleep"]) is None
    assert _linux.parse_applet(None, ["sleep"]) is None
