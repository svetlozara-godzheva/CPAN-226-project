from dataclasses import dataclass


@dataclass
class CidrModel:
    cidr: str = ""
    error: str = ""

    
    mask: int | None = None
    subnet_mask: "IpAddress | None" = None
    inverted_mask: "IpAddress | None" = None
    network_address: "IpAddress | None" = None
    broadcast_address: "IpAddress | None" = None  # None for /31 and /32
    first_usable: "IpAddress | None" = None
    last_usable: "IpAddress | None" = None
    total_addresses: int | None = None
    usable_addresses: int | None = None


@dataclass
class SubnetModel:
    ip: str = ""
    hosts: str = ""
    ip_error: str = ""
    hosts_error: str = ""

    
    mask: int | None = None
    subnet_mask: "IpAddress | None" = None
    inverted_mask: "IpAddress | None" = None
    network_address: "IpAddress | None" = None
    broadcast_address: "IpAddress | None" = None  # None for /31 and /32
    first_usable: "IpAddress | None" = None
    last_usable: "IpAddress | None" = None
    total_addresses: int | None = None
    usable_addresses: int | None = None


@dataclass
class IpAddress:
    octet_1: int
    octet_2: int
    octet_3: int
    octet_4: int

    # IpAddress(255, 255, 255, 0) -> "255.255.255.0"
    def as_string(self) -> str:
        return f"{self.octet_1}.{self.octet_2}.{self.octet_3}.{self.octet_4}"

    # 255.255.255.0 -> 11111111.11111111.11111111.00000000
    def as_binary(self) -> str:
        return f"{self.octet_1:08b}.{self.octet_2:08b}.{self.octet_3:08b}.{self.octet_4:08b}"

    def previous(self):
        octet_1 = self.octet_1
        octet_2 = self.octet_2
        octet_3 = self.octet_3
        octet_4 = self.octet_4

        octet_4 = octet_4 - 1
        if octet_4 < 0:
            octet_4 = 255
            octet_3 = octet_3 - 1

        if octet_3 < 0:
            octet_3 = 255
            octet_2 = octet_2 - 1

        if octet_2 < 0:
            octet_2 = 255
            octet_1 = octet_1 - 1

        if octet_1 < 0:
            raise Exception("Address out of range")

        return IpAddress(octet_1, octet_2, octet_3, octet_4)

    def next(self):
        octet_1 = self.octet_1
        octet_2 = self.octet_2
        octet_3 = self.octet_3
        octet_4 = self.octet_4

        octet_4 = octet_4 + 1
        if octet_4 > 255:
            octet_4 = 0
            octet_3 = octet_3 + 1

        if octet_3 > 255:
            octet_3 = 0
            octet_2 = octet_2 + 1

        if octet_2 > 255:
            octet_2 = 0
            octet_1 = octet_1 + 1

        if octet_1 > 255:
            raise Exception("Address out of range")

        return IpAddress(octet_1, octet_2, octet_3, octet_4)


@dataclass
class CidrRange:
    address: IpAddress
    cidr: int


def logical_and(left: IpAddress, right: IpAddress):
    octet1 = left.octet_1 & right.octet_1
    octet2 = left.octet_2 & right.octet_2
    octet3 = left.octet_3 & right.octet_3
    octet4 = left.octet_4 & right.octet_4
    return IpAddress(
        octet_1=octet1, octet_2=octet2, octet_3=octet3, octet_4=octet4
    )


def logical_or(left: IpAddress, right: IpAddress):
    octet1 = left.octet_1 | right.octet_1
    octet2 = left.octet_2 | right.octet_2
    octet3 = left.octet_3 | right.octet_3
    octet4 = left.octet_4 | right.octet_4
    return IpAddress(
        octet_1=octet1, octet_2=octet2, octet_3=octet3, octet_4=octet4
    )


# 8 -> 255.0.0.0
# 9 -> 255.128.0.0
# 16 -> 255.255.0.0
# 15 -> 255.254.0.0
# 24 -> 255.255.255.0
# 24 -> 11111111.11111111.11111111.00000000
def cidr_to_address(mask: int) -> IpAddress:
    OCTET_VALUES = [0, 128, 192, 224, 240, 248, 252, 254, 255]

    remaining = mask
    octets = []
    for _ in range(4):
        ones = min(remaining, 8)
        octets.append(OCTET_VALUES[ones])
        remaining = remaining - ones

    return IpAddress(
        octet_1=octets[0],
        octet_2=octets[1],
        octet_3=octets[2],
        octet_4=octets[3],
    )


# 24 (inverted) -> 00000000.00000000.00000000.11111111
def inverted_mask(mask: int) -> IpAddress:
    OCTET_VALUES = [255, 127, 63, 31, 15, 7, 3, 1, 0]

    remaining = mask
    octets = []
    for _ in range(4):
        ones = min(remaining, 8)
        octets.append(OCTET_VALUES[ones])
        remaining = remaining - ones

    return IpAddress(
        octet_1=octets[0],
        octet_2=octets[1],
        octet_3=octets[2],
        octet_4=octets[3],
    )
