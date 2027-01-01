package handlers

import (
	"net"

	Enums "masterdnsvpn-go/internal/enums"
	VpnProto "masterdnsvpn-go/internal/vpnproto"
)

func init() {
	RegisterHandler(Enums.PACKET_BUNDLED_FRAMES, handleBundledFrames)
}

func handleBundledFrames(c ClientContext, packet VpnProto.Packet, addr *net.UDPAddr) error {
	sawData := false
	err := VpnProto.ForEachBundledSubFrame(packet, func(sub VpnProto.Packet) bool {
		c.NotifyPacket(sub.PacketType, true)
		if !sawData && (sub.PacketType == Enums.PACKET_STREAM_DATA || sub.PacketType == Enums.PACKET_STREAM_RESEND) {
			sawData = true
			c.NotePulledData(sub.PacketType)
		}
		if c.PreprocessInboundPacket(sub) {
			return true
		}
		handler := dispatchTable[sub.PacketType]
		var subErr error
		if handler != nil {
			subErr = handler(c, sub, addr)
		} else {
			subErr = handleGenericPacket(c, sub, addr)
		}
		if subErr != nil {
			c.Log().Debugf("Error dispatching bundled frame (Type %d, Stream %d): %v", sub.PacketType, sub.StreamID, subErr)
		}
		return true
	})
	if err != nil {
		return err
	}
	return nil
}
