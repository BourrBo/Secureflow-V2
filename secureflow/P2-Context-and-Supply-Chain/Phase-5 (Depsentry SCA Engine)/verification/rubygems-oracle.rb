require "rubygems"
STDIN.each_line do |line|
  lhs, rhs = line.chomp.split("\t", -1)
  begin
    puts(Gem::Version.new(lhs) <=> Gem::Version.new(rhs))
  rescue ArgumentError
    puts "unsupported"
  end
end

