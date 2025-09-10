#Name: Anshu Avinash
#CS 372
#Date: 03/09/2025
#Programming Project: Traceroute (Portfolio Project) 

#sources:
# https://tools.ietf.org/html/rfc792
# https://networklessons.com/cisco/ccna-routing-switching/traceroute


import os
from socket import *
import struct
import time
import select

class IcmpHelperLibrary:
   



    class IcmpPacket:
        def __init__(self):
            """Initialize ICMP packet attributes."""
            self.__icmpTarget = ""
            self.__destinationIpAddress = ""
            self.__header = b''
            self.__data = b''
            self.__dataRaw = ""
            self.__icmpType = 8  # Default to Echo Request
            self.__icmpCode = 0
            self.__packetChecksum = 0
            self.__packetIdentifier = os.getpid() & 0xFFFF
            self.__packetSequenceNumber = 0
            self.__ipTimeout = 5
            self.__ttl = 255
            self.echoResults = []  # Store ICMP replies for statistics

        def setIcmpTarget(self, icmpTarget):
            """Set target host and resolve its IP."""
            self.__icmpTarget = icmpTarget.strip()
            if self.__icmpTarget:
                self.__destinationIpAddress = gethostbyname(self.__icmpTarget)
        
        def getRawPacket(self):
            """Returns the raw ICMP packet data."""
            return self.__header + self.__data

        def __recalculateChecksum(self):
            """Calculate ICMP checksum."""
            packet = self.__header + self.__data
            checksum = 0
            countTo = (len(packet) // 2) * 2
            count = 0

            while count < countTo:
                thisVal = (packet[count + 1] << 8) + packet[count]
                checksum += thisVal
                checksum &= 0xFFFFFFFF
                count += 2

            if countTo < len(packet):
                checksum += packet[-1]
                checksum &= 0xFFFFFFFF

            checksum = (checksum >> 16) + (checksum & 0xFFFF)
            checksum = (checksum >> 16) + checksum
            self.__packetChecksum = htons(~checksum & 0xFFFF)  # Convert to network byte order

        def __packHeader(self):
            """Pack ICMP header fields into binary format."""
            self.__header = struct.pack("!BBHHH",
                                        self.__icmpType,
                                        self.__icmpCode,
                                        self.__packetChecksum,
                                        self.__packetIdentifier,
                                        self.__packetSequenceNumber)

        def __encodeData(self):
            """Prepare ICMP payload (timestamp + raw data)."""
            sendTime = time.time()  #  Capture exact send time
            timestamp = struct.pack("d", sendTime)  
            self.__data = timestamp + self.__dataRaw.encode()


        def __packAndRecalculateChecksum(self):
            """Recalculate checksum after updating header and data."""
            self.__packHeader()
            self.__encodeData()
            self.__recalculateChecksum()
            self.__packHeader()  # Update header with new checksum

        def buildPacket_echoRequest(self, packetIdentifier, sequenceNumber):
            """Build an ICMP Echo Request packet."""
            self.__packetIdentifier = packetIdentifier  # Assign the identifier
            self.__packetSequenceNumber = sequenceNumber
            
            sendTime = time.time()  #  Capture exact send time
            self.__dataRaw = "ABCDEFGHIJKLMNOPQRSTUVWX"  # Payload remains the same
            self.__data = struct.pack("d", sendTime) + self.__dataRaw.encode()  #  Store timestamp in packet
            
            self.__packAndRecalculateChecksum()  #  Ensure checksum is calculated after modifying data

        def sendEchoRequest(self):
            """Send ICMP Echo Request and process response."""
            if not self.__icmpTarget:
                self.setIcmpTarget("127.0.0.1")

            print(f"Pinging {self.__icmpTarget} ({self.__destinationIpAddress})...")

            try:
                mySocket = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP)
                mySocket.setsockopt(IPPROTO_IP, IP_TTL, struct.pack('I', self.__ttl))
                mySocket.settimeout(self.__ipTimeout)
            except PermissionError:
                print("ERROR: ICMP requires admin/root privileges!")
                return False

            try:
                # ✅ Store the send timestamp
                send_time = time.time()

                # Send ICMP Echo Request
                mySocket.sendto(self.__header + self.__data, (self.__destinationIpAddress, 0))

                # Wait for reply within timeout
                ready = select.select([mySocket], [], [], self.__ipTimeout)
                if not ready[0]:
                    print("Request timed out.")
                    return False

                recvPacket, addr = mySocket.recvfrom(1024)  # Receive response
                recv_time = time.time()  # ✅ Capture receive timestamp

                print(f"Received {len(recvPacket)} bytes from {addr[0]}")

                ipHeaderLen = (recvPacket[0] & 0x0F) * 4
                icmpType, icmpCode = struct.unpack("BB", recvPacket[ipHeaderLen:ipHeaderLen + 2])

                if icmpType == 0:  # Echo Reply (successful ping)
                    # ✅ Use stored send_time instead of extracting from payload
                    rtt = (recv_time - send_time) * 1000  # Convert to milliseconds
                    print(f"Reply from {addr[0]}: time={rtt:.2f} ms")
                    return recvPacket  # Return packet data for further processing

            except timeout:
                print("Request timed out (by exception).")
            finally:
                mySocket.close()

            return False  # Return failure if no valid response received

    class IcmpPacket_EchoReply:
        def __init__(self, recvPacket, destinationIpAddress, echoResults):
            """ Constructor to initialize ICMP reply packet details. """
            self.__recvPacket = recvPacket
            
            self.__destinationIpAddress = destinationIpAddress
            self.__echoResults = echoResults  
            if self.__recvPacket is None:
                print("ERROR: recvPacket is lost immediately after assignment!")
            else:
                print(f"DEBUG: recvPacket successfully stored in IcmpPacket_EchoReply. Length = {len(self.__recvPacket)} bytes")
            
            self.roundTripTime = self.__calculateRoundTripTime()

            self.__isValidResponse = False  # Response validity flag
            self.__IcmpIdentifier_isValid = False
            self.__IcmpSequenceNumber_isValid = False
            self.__IcmpData_isValid = False
            

            # Extract reply data immediately after initializing
            self.extractReplyData()

            

        def __calculateRoundTripTime(self):  
            return -1
            """ Extracts the timestamp from the received packet and computes RTT """
            try:
                if not hasattr(self, "_IcmpPacket_EchoReply__recvPacket") or self._IcmpPacket_EchoReply__recvPacket is None:
                    print(f"ERROR: recvPacket is invalid inside IcmpPacket_EchoReply. Attributes available: {dir(self)}")
                    return -1

                print(f"DEBUG: Inside __calculateRoundTripTime, recvPacket length = {len(self._IcmpPacket_EchoReply__recvPacket)}")

                if len(self._IcmpPacket_EchoReply__recvPacket) < 36:  # Ensure enough bytes for timestamp extraction
                    print(f"ERROR: recvPacket is too short ({len(self._IcmpPacket_EchoReply__recvPacket)} bytes). Expected at least 36 bytes.")
                    return -1

                # Extract timestamp from the correct position
                timestamp_bytes = self._IcmpPacket_EchoReply__recvPacket[28:36]

                # Validate that the extracted bytes are not empty or garbage
                if len(timestamp_bytes) != 8:
                    print(f"ERROR: Timestamp extraction failed. Expected 8 bytes, got {len(timestamp_bytes)} bytes.")
                    return -1

                sendTime = struct.unpack("!d", timestamp_bytes)[0]

                # Validate timestamp (should be a reasonable positive value)
                if sendTime < 0 or sendTime > time.time():
                    print(f"ERROR: Extracted timestamp is invalid: {sendTime}")
                    return -1

                rtt = (time.time() - sendTime) * 1000  # Convert to milliseconds

                print(f"DEBUG: Sent Time = {sendTime}, Current Time = {time.time()}, RTT = {rtt:.2f} ms")
                return rtt  
            except struct.error as e:
                print(f"ERROR: Struct unpacking failed - {e}")
                return -1  # Error in RTT calculation
            except AttributeError:
                print("ERROR: recvPacket is not set properly.")
                return -1
            except Exception as e:
                print(f"ERROR: Unexpected issue in RTT calculation - {e}")
                return -1  


        #  Getter Methods for Validation Flags
        def getIcmpIdentifier_isValid(self):
            return self.__IcmpIdentifier_isValid

        def getIcmpSequenceNumber_isValid(self):
            return self.__IcmpSequenceNumber_isValid

        def getIcmpData_isValid(self):
            return self.__IcmpData_isValid

        #  Setter Methods for Validation Flags
        def setIcmpIdentifier_isValid(self, value):
            self.__IcmpIdentifier_isValid = value

        def setIcmpSequenceNumber_isValid(self, value):
            self.__IcmpSequenceNumber_isValid = value

        def setIcmpData_isValid(self, value):
            self.__IcmpData_isValid = value

        #  ICMP Field Extraction Methods
        def getIcmpType(self):
            return self.__unpackByFormatAndPosition("B", 20)

        def getIcmpCode(self):
            return self.__unpackByFormatAndPosition("B", 21)

        def getIcmpHeaderChecksum(self):
            return self.__unpackByFormatAndPosition("H", 22)

        def getIcmpIdentifier(self):
            return self.__unpackByFormatAndPosition("H", 24)

        def getIcmpSequenceNumber(self):
            result = self.__unpackByFormatAndPosition("H", 26)
            if result is None:
                print("Warning: Could not extract Sequence Number.")
                return -1  # Return -1 to indicate failure
            return result

        def getDateTimeSent(self):
            """ Extracts and returns the timestamp from the received packet. """
            try:
                timestamp = struct.unpack("d", self.__recvPacket[28:36])[0]  # Extract 8-byte timestamp
                # print(f"DEBUG: Extracted timestamp from packet = {timestamp}")
                return timestamp
            except struct.error:
                print("Error: Could not extract timestamp.")
                return 0  # Return 0 if extraction fails




        def getIcmpData(self):
            """ Extracts the data portion of the ICMP reply. """
            try:
                return self.__recvPacket[36:].decode('utf-8', errors='ignore')
            except UnicodeDecodeError:
                print("Error: Unable to decode ICMP data.")
                return None

        def isValidResponse(self):
            return self.__isValidResponse

        def setIsValidResponse(self, booleanValue):
            self.__isValidResponse = booleanValue

        def __unpackByFormatAndPosition(self, formatCode, basePosition):
            """ Extracts binary values from the received packet. """
            numberOfBytes = struct.calcsize(formatCode)

            if len(self.__recvPacket) < basePosition + numberOfBytes:
                print(f"Error: Packet too short. Expected at least {basePosition + numberOfBytes} bytes, got {len(self.__recvPacket)} bytes.")
                return None

            return struct.unpack("!" + formatCode, self.__recvPacket[basePosition:basePosition + numberOfBytes])[0]

        def extractReplyData(self):
            """ Extracts relevant fields from the received packet and validates response. """
            if len(self.__recvPacket) < 28:
                print(f"Error: Packet too short. Expected at least 28 bytes, got {len(self.__recvPacket)} bytes.")
                return

            ipHeaderLen = (self.__recvPacket[0] & 0x0F) * 4
            icmpType, icmpCode, _, icmpIdentifier, icmpSequenceNumber = struct.unpack("!BBHHH", self.__recvPacket[ipHeaderLen:ipHeaderLen + 8])

            self.__isValidResponse = True
            self.__IcmpIdentifier_isValid = True
            self.__IcmpSequenceNumber_isValid = True
            self.__IcmpData_isValid = True

        def printResultToConsole(self):
            """ Displays final ping statistics including RTT and packet loss. """
            print(f"Reply from {self.__destinationIpAddress}: Type={self.getIcmpType()}, Code={self.getIcmpCode()}, time={self.roundTripTime:.2f} ms")

            # Initialize statistics for RTT calculations
            validRtts = []  # Store RTTs for valid responses
            totalPackets = len(self.__echoResults)
            lostPackets = 0

            for icmpPacket in self.__echoResults:
                if not icmpPacket.isValidResponse():
                    lostPackets += 1
                    print("ERROR: Invalid response received.")
                    if not icmpPacket.getIcmpSequenceNumber_isValid():
                        print(f"  Sequence Number Mismatch: Expected {icmpPacket.getIcmpSequenceNumber()}, Received {self.getIcmpSequenceNumber()}")
                    if not icmpPacket.getIcmpIdentifier_isValid():
                        print(f"  Packet Identifier Mismatch: Expected {icmpPacket.getIcmpIdentifier()}, Received {self.getIcmpIdentifier()}")
                    if not icmpPacket.getIcmpData_isValid():
                        print(f"  Raw Data Mismatch: Expected {icmpPacket.getIcmpData()}, Received {self.getIcmpData()}")
                    continue  # Skip invalid packets for RTT calculations

                #  Extract and verify the send time
                sendTime = icmpPacket.getDateTimeSent()
                if sendTime is None or sendTime == 0:
                    print("Warning: Invalid sendTime extracted, skipping RTT calculation for this packet.")
                    continue

                #  Capture current time in seconds and calculate RTT
                receiveTime = time.time()
                rtt = max(0, (receiveTime - sendTime) * 1000)  # Convert to ms & prevent negatives

                #  Debugging Output
                # print(f"DEBUG: RTT Calculated = {rtt:.2f} ms")

                validRtts.append(rtt)

            #  Calculate statistics correctly
            if validRtts:
                minRtt = min(validRtts)
                maxRtt = max(validRtts)
                avgRtt = sum(validRtts) / len(validRtts)
            else:
                minRtt = maxRtt = avgRtt = 0  # No valid responses

            #  Calculate packet loss percentage
            packetLossRate = (lostPackets / totalPackets) * 100 if totalPackets > 0 else 0

            #  Print summary statistics
            print("\n--- Ping Statistics ---")
            print(f"Packets: Sent = {totalPackets}, Received = {totalPackets - lostPackets}, Lost = {lostPackets} ({packetLossRate:.2f}% loss)")
            print(f"RTT: Minimum = {minRtt:.2f} ms, Maximum = {maxRtt:.2f} ms, Average = {avgRtt:.2f} ms\n")

    __DEBUG_IcmpHelperLibrary = False                  # Allows for debug output

   
    def __extractIcmpTypeCode(self, recvPacket):
        """ Extracts ICMP Type and Code from the received packet. """
        icmpHeader = recvPacket[20:22]  # ICMP header starts after 20 bytes of IP header
        icmp_type, icmp_code = struct.unpack("!BB", icmpHeader)
        return icmp_type, icmp_code

    def __sendIcmpEchoRequest(self, host):
        """ Sends ICMP Echo Requests to the target and validates responses. """
        print(f"Sending ICMP Echo Requests to {host}...\n") if self.__DEBUG_IcmpHelperLibrary else None
        self.echoResults = []  # Store all replies

        for i in range(4):  # Send 4 ICMP Echo Requests
            icmpPacket = IcmpHelperLibrary.IcmpPacket()
            packetIdentifier = (os.getpid() & 0xFFFF)  # 16-bit identifier
            packetSequenceNumber = i

            icmpPacket.buildPacket_echoRequest(packetIdentifier, packetSequenceNumber)
            icmpPacket.setIcmpTarget(host)

            # Send ICMP Request & Receive Reply
            recvPacket = icmpPacket.sendEchoRequest()

            if recvPacket:
                # Extract ICMP header from received packet
                print(f"DEBUG: Passing recvPacket with {len(recvPacket)} bytes to IcmpPacket_EchoReply.")
                icmp_type, icmp_code = self.__extractIcmpTypeCode(recvPacket)

                if icmp_type == 0:  # Echo Reply (successful ping)
                    icmpReply = IcmpHelperLibrary.IcmpPacket_EchoReply(
                        recvPacket=recvPacket,
                        destinationIpAddress=icmpPacket._IcmpPacket__destinationIpAddress,
                        echoResults=self.echoResults
                    )
                    if icmpReply is None or icmpReply._IcmpPacket_EchoReply__recvPacket is None:
                        print("ERROR: recvPacket is lost when passed to IcmpPacket_EchoReply!")
                    self.echoResults.append(icmpReply)  # Store EchoReply object
                    print(f"Reply from {icmpPacket._IcmpPacket__destinationIpAddress}: time={icmpReply.roundTripTime:.2f} ms")

                elif icmp_type == 3:  # Destination Unreachable
                    print(f"Type={icmp_type} Code={icmp_code} (Destination Unreachable)")

                elif icmp_type == 11:  # Time Exceeded
                    print(f"Type={icmp_type} Code={icmp_code} (Time Exceeded in Transit)")

            # Debug output
            if self.__DEBUG_IcmpHelperLibrary:
                icmpPacket.printIcmpPacketHeader_hex()
                icmpPacket.printIcmpPacket_hex()

            time.sleep(1)  # Wait 1 second between packets

        # Print final ping statistics
        if self.echoResults:
            print("\n--- Ping Statistics ---")
            for result in self.echoResults:
                result.printResultToConsole()

    def __sendIcmpTraceRoute(self, host, maxHops=30, timeout=2):
        """ Sends ICMP packets to trace the route to the target host. """
            
        print("Starting traceroute...") if self.__DEBUG_IcmpHelperLibrary else None
        
        print(f"Traceroute to {host}")

        for ttl in range(1, maxHops + 1):  
            icmpPacket = IcmpHelperLibrary.IcmpPacket()  # Create an ICMP packet
            packetIdentifier = os.getpid() & 0xFFFF  # Use process ID as identifier
            packetSequenceNumber = ttl  # Sequence number increases with TTL

            icmpPacket.buildPacket_echoRequest(packetIdentifier, packetSequenceNumber)  
            icmpPacket.setIcmpTarget(host)

                # Create raw socket for sending with correct TTL
            send_socket = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP)
            send_socket.setsockopt(SOL_IP,IP_TTL, ttl)  
            send_socket.settimeout(timeout)

                # Start time for RTT calculation
            start_time = time.time()
            send_socket.sendto(icmpPacket.getRawPacket(), (host, 0))  

            try:
                # Create raw socket to receive ICMP replies
                recv_socket = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP)
                recv_socket.settimeout(timeout)

                recvPacket, addr = recv_socket.recvfrom(1024)  
                rtt = (time.time() - start_time) * 1000  # Calculate RTT in ms

                    # Extract ICMP Type and Code
                icmp_header = recvPacket[20:28]  
                icmp_type, icmp_code = struct.unpack("BB", icmp_header[:2])  

                # Determine message type
                if icmp_type == 11:  
                     message = "(Time to Live exceeded in Transit)"
                elif icmp_type == 3:  
                    message = "(Host Unreachable)" if icmp_code == 1 else "(Port Unreachable)"
                else:
                    message = "(Unknown Response)"

                    # Print formatted output
                print(f"TTL={ttl}  RTT={round(rtt, 2)}ms  Type={icmp_type}  Code={icmp_code}  {message}  {addr[0]}")

                if addr[0] == host:  # If destination is reached, stop
                    break

            except TimeoutError:
                print(f"TTL={ttl}  RTT=*  Request Timed Out")
            except Exception as e:
                print(f"TTL={ttl}  Error: {e}")

            finally:
                send_socket.close()
                recv_socket.close()



    
    def sendPing(self, targetHost):
        """ Initiates an ICMP ping request. """
        print("Pinging", targetHost)
        self.__sendIcmpEchoRequest(targetHost)


    def traceRoute(self, targetHost):
        """ Initiates the traceroute process. """
        print("Starting traceroute...")
        self.__sendIcmpTraceRoute(targetHost)





def main():
    icmpHelperPing = IcmpHelperLibrary()


    # Choose one of the following by uncommenting out the line
    icmpHelperPing.sendPing(" 209.233.126.254")
    # icmpHelperPing.sendPing('www.google.com')
    # icmpHelperPing.sendPing("gaia.cs.umass.edu")
    icmpHelperPing.traceRoute("164.151.129.20")
    # icmpHelperPing.traceRoute("122.56.99.243")


if __name__ == "__main__":
    main()
