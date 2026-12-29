class TbenchRedbox < Formula
  include Language::Python::Virtualenv

  desc "Open-source MCP security firewall, lockfile pinner, and agent red-team benchmark"
  homepage "https://github.com/Tbench-AI/redbox"
  url "https://files.pythonhosted.org/packages/source/t/tbench-redbox/tbench_redbox-0.1.0.tar.gz"
  license "Apache-2.0"

  depends_on "python@3.12"

  def install
    virtualenv_install_with_resources
  end

  test do
    assert_match "tbench-redbox", shell_output("#{bin}/redbox --version")
    output = shell_output("#{bin}/redbox scan demo:clean --format json")
    assert_match "\"status\": \"PASS\"", output
  end
end
