def program_class(name)
  raise "expected a snake_case program name" unless /\A[a-z][a-z0-9]*(?:_[a-z0-9]+)*\z/.match?(name)
  klass = name.split("_").map(&:capitalize).join
  raise "reserved class name #{klass}" if Object.const_defined?(klass) || klass.start_with?("Melocore")
  klass
end
