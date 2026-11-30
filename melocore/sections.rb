module MelocoreSections
  def self.tcx?(section)
    %w[tcx/ingress tcx/egress tc/ingress tc/egress].include?(section)
  end
end
