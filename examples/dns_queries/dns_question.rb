module DnsQuestion
  # Decode the first question in the captured DNS message. Its name starts
  # at offset 12, so there is no earlier domain name to compress against.
  def self.format_record(event)
    length = event.captured
    message = event.message
    return nil unless length.between?(17, message.bytesize)
    pos = 12
    labels = []
    loop do
      return nil if pos >= length
      size = message.getbyte(pos)
      pos += 1
      break if size.zero?
      return nil if size > 63 || pos + size >= length
      label = String.new
      message.byteslice(pos, size).each_byte do |byte|
        if byte.between?(33, 126) && byte != 46 && byte != 92
          label << byte.chr
        else
          label << format("\\%03d", byte)
        end
      end
      labels << label
      pos += size
    end
    return nil if pos - 12 > 255 || pos + 4 > length
    qtype = message.byteslice(pos, 2).unpack1("n")
    destination = case event.version
                  when 4 then event.destination.byteslice(0, 4).bytes.join(".")
                  when 6 then event.destination.unpack("n8").map { |part| part.to_s(16) }.join(":")
                  else return nil
                  end
    "dst=#{destination} qname=#{labels.join(".")}. qtype=#{qtype}"
  end
end
