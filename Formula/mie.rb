require "digest"
require "json"

class Mie < Formula
  desc "Local C++20 malware inspection engine with confined per-file scanning worker"
  homepage "https://github.com/Dexmond-Technologies/MIE"
  url "https://github.com/Dexmond-Technologies/MIE/archive/refs/tags/v1.1.0.tar.gz"
  sha256 "47fe7f811cdf69d74e0d52ec510c80b97f8db2722ed3671362f9c466de325386"
  license "Apache-2.0"
  head "https://github.com/Dexmond-Technologies/MIE.git", branch: "main"

  # Worker confinement (Landlock + seccomp-bpf) is implemented for Linux.
  # macOS builds are not supported for confined scanning in v1.1.0.
  depends_on :linux

  depends_on "cmake" => :build
  depends_on "ninja" => :build
  depends_on "pkg-config" => :build
  depends_on "bzip2"
  depends_on "nlohmann-json"
  depends_on "openssl@3"
  depends_on "xz"
  depends_on "zlib"

  resource "yara" do
    url "https://github.com/VirusTotal/yara/archive/refs/tags/v4.5.1.tar.gz"
    sha256 "011b95f903d8fc22de50aa1e3c1bf4ed598dbde6f9ea45176945cec5520452dc"
  end

  def install
    yara_prefix = buildpath/"yara-prefix"

    resource("yara").stage do
      system "patch", "-p1", "-i", buildpath/"engine/vcpkg-ports/yara/Disable-module-elf.patch"
      cp buildpath/"engine/vcpkg-ports/yara/CMakeLists.txt", Pathname.pwd/"CMakeLists.txt"
      system "cmake", "-S", ".", "-B", "build", "-G", "Ninja",
             "-DCMAKE_BUILD_TYPE=Release",
             "-DCMAKE_INSTALL_PREFIX=#{yara_prefix}",
             "-DDISABLE_INSTALL_TOOLS=ON",
             *std_cmake_args(install_prefix: yara_prefix)
      system "cmake", "--build", "build"
      system "cmake", "--install", "build"
    end

    system "cmake", "-S", "engine", "-B", "build", "-G", "Ninja",
           "-DCMAKE_BUILD_TYPE=Release",
           "-DCMAKE_PREFIX_PATH=#{yara_prefix}",
           "-DMIE_REPO_ROOT=#{buildpath}",
           "-DMIE_WITH_RULES=ON",
           "-DMIE_BUILD_TESTS=OFF",
           "-DWITH_UI=OFF",
           *std_cmake_args
    system "cmake", "--build", "build", "--target", "mie", "mie-service", "mie-worker"

    # Keep mie, mie-service, mie-worker, and SHA-256-pinned data/ co-located in libexec
    # because mie-service resolves mie-worker and data/ next to its own executable path.
    libexec.install "build/mie", "build/mie-service", "build/mie-worker"

    pins = JSON.parse((buildpath/"build/generated/data_pins.json").read)
    data_root = (libexec/"data").expand_path
    build_root = buildpath.expand_path
    pins.each do |pin|
      src_rel = pin.fetch("source").to_s
      dst_rel = pin.fetch("path").to_s
      if src_rel.empty? || dst_rel.empty? ||
         Pathname.new(src_rel).absolute? || Pathname.new(dst_rel).absolute? ||
         src_rel.split(%r{[\\/]}).include?("..") || dst_rel.split(%r{[\\/]}).include?("..")
        odie "Disallowed path in data_pins.json: source=#{src_rel.inspect}, path=#{dst_rel.inspect}"
      end

      src = (build_root/src_rel).expand_path
      dst = (data_root/dst_rel).expand_path
      unless src.to_s.start_with?("#{build_root}/") && dst.to_s.start_with?("#{data_root}/")
        odie "Path traversal rejected in data_pins.json: source=#{src_rel.inspect}, path=#{dst_rel.inspect}"
      end

      expected_sha = pin["sha256"]
      if expected_sha && !expected_sha.to_s.empty?
        actual_sha = Digest::SHA256.file(src).hexdigest
        unless actual_sha.casecmp?(expected_sha.to_s)
          odie "SHA-256 mismatch for #{src_rel}: expected #{expected_sha}, got #{actual_sha}"
        end
      end

      dst.dirname.mkpath
      cp src, dst
    end

    bin.install_symlink libexec/"mie"
    bin.install_symlink libexec/"mie-service"
    pkgshare.install "LICENSE", "NOTICE", "THIRD-PARTY-NOTICES"
  end

  def caveats
    <<~EOS
      Dexmond MIE runs scans through its per-user local service (`mie-service`)
      and confined per-file worker (`mie-worker`).

      Start the local service in one terminal (or via your user session):
        mie-service

      Then scan files or directories:
        mie scan /path/to/file
        mie --json scan /path/to/folder
    EOS
  end

  test do
    assert_match "1.1.0", Utils.safe_popen_read(bin/"mie", "version")

    run_dir = testpath/"run"
    run_dir.mkpath
    run_dir.chmod 0700
    endpoint = run_dir/"mie-test.sock"
    quarantine = testpath/"quarantine"
    quarantine.mkpath
    quarantine.chmod 0700

    clean_file = testpath/"clean.txt"
    clean_file.write "Dexmond MIE Homebrew smoke test\n"

    pid = spawn(libexec/"mie-service",
                "--endpoint", endpoint.to_s,
                "--data", (libexec/"data").to_s,
                "--quarantine", quarantine.to_s)
    begin
      60.times do
        break if system(bin/"mie", "--endpoint", endpoint.to_s, "ping", out: File::NULL, err: File::NULL)
        sleep 0.25
      end

      output = Utils.safe_popen_read(bin/"mie", "--endpoint", endpoint.to_s, "--json", "scan", clean_file.to_s)
      assert_match '"verdict":"CLEAN"', output.delete(" \n")
    ensure
      system(bin/"mie", "--endpoint", endpoint.to_s, "shutdown", out: File::NULL, err: File::NULL)
      exited = false
      20.times do
        if Process.waitpid(pid, Process::WNOHANG)
          exited = true
          break
        end
        sleep 0.25
      end
      unless exited
        Process.kill("TERM", pid) rescue nil
        sleep 0.5
        unless (Process.waitpid(pid, Process::WNOHANG) rescue true)
          Process.kill("KILL", pid) rescue nil
          Process.waitpid(pid) rescue nil
        end
      end
    end
  end
end
