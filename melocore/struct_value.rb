module MelocoreStructValue
  def self.integer(field, value, min, max)
    raise TypeError, "#{field}: expected Integer" unless value.is_a?(Integer)
    raise RangeError, "#{field}: expected #{min}..#{max}" unless value.between?(min, max)
    value
  end

  def self.integers(field, values, count, min, max)
    raise TypeError, "#{field}: expected Array" unless values.is_a?(Array)
    raise ArgumentError, "#{field}: expected #{count} elements" unless values.size == count
    values.each { |value| integer(field, value, min, max) }
    values
  end

  def self.bytes(field, value, size)
    raise TypeError, "#{field}: expected String" unless value.is_a?(String)
    raise ArgumentError, "#{field}: expected #{size} bytes" unless value.bytesize == size
    value.b
  end
end
