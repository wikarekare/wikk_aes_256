# -*- ruby -*-
# Hack to add back in has_rdoc until Hoe stops calling it.
# It got deprecated in Ruby 4.0, being obsolete for years
class Gem::Specification
  def has_rdoc=(val); end
end
# hoe-yard is still calling exists?
unless File.respond_to?(:exists?)
  File.singleton_class.alias_method :exists?, :exist?
end

require 'hoe'
Hoe.plugin :yard

Hoe.spec 'wikk_aes_256' do
  self.version = "0.1.9"
  self.readme_file = 'README.md'
  self.developer( 'Rob Burrowes', 'r.burrowes@auckland.ac.nz')
  remote_rdoc_dir = '' # Release to root

  self.yard_title = 'wikk_aes_256'
  self.yard_options = [ '--markup', 'markdown', '--protected' ]
end

# Validate manfest.txt
# rake check_manifest

# Local checking. Creates pkg/
# rake gem

# create doc/
# rake docs

# Copy up to rubygem.org
# rake release VERSION=1.0.1
