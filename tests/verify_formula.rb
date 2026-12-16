#!/usr/bin/env ruby
# Supply-chain & formula security invariants check for Dexmond homebrew-tap.
require "pathname"

formula_path = Pathname.new(__dir__).parent/"Formula/mie.rb"
src = formula_path.read

# 1. All URLs must be HTTPS (zero plaintext http://)
urls = src.scan(/(?:url|homepage)\s+"([^"]+)"/).flatten
abort("No URLs found in Formula/mie.rb") if urls.empty?
urls.each do |u|
  abort("Non-HTTPS URL rejected: #{u}") unless u.start_with?("https://")
end

# 2. All sha256 pins must be valid 64-hex digests
shas = src.scan(/^\s*sha256\s+"([^"]+)"/).flatten
abort("Expected >= 2 sha256 pins in Formula/mie.rb, got #{shas.length}") if shas.length < 2
shas.each do |s|
  abort("Invalid sha256 digest: #{s}") unless s.match?(/\A[0-9a-f]{64}\z/)
end

# 3. No unquoted shell_output interpolation in test block
abort("Unsafe shell_output interpolation detected") if src.include?("shell_output(")
abort("Missing Utils.safe_popen_read in test block") unless src.include?("Utils.safe_popen_read(")

# 4. Path traversal & SHA-256 pin verification present for data_pins.json
abort("Missing data_pins path traversal confinement") unless src.include?("Path traversal rejected in data_pins.json")
abort("Missing data_pins SHA-256 verification") unless src.include?("Digest::SHA256.file(src).hexdigest")

# 5. Bounded process shutdown in test ensure block
abort("Missing bounded Process.waitpid WNOHANG shutdown") unless src.include?("Process::WNOHANG")

puts "HOMEBREW_TAP_FORMULA_SECURITY_PASS: #{urls.length} HTTPS URLs, #{shas.length} SHA-256 pins, confinement & safe_popen verified"
