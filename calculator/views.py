from django.shortcuts import render

from .models import (
    CidrModel,
    CidrRange,
    IpAddress,
    SubnetModel,
    logical_and,
    logical_or,
    cidr_to_address,
    inverted_mask,
)


def cidr(request):
    model = CidrModel()
    if request.method == "POST":
        model.cidr = request.POST.get("cidr", "")

        # 192.168.1.0/24
        cidrRange, error = try_parse_range(model.cidr)
        print(f"CIDR input received: {cidrRange}")

        if error:
            model.error = error
            return render(request, "cidr.html", {"model": model})

        subnetMask = cidr_to_address(cidrRange.cidr)
        invertedMask = inverted_mask(cidrRange.cidr)
        startIp = logical_and(cidrRange.address, subnetMask)
        endIp = logical_or(startIp, invertedMask)
        broadcastAddress = endIp
        totalSubnetAddresses = 2 ** (32 - cidrRange.cidr)

        # /31 and /32 are too small to give up an address for the network and the broadcast,
        # therefore every address in them is usable.
        if cidrRange.cidr >= 31:
            firstUsableIP = startIp
            lastUsableIP = endIp
            usableAddresses = totalSubnetAddresses
            broadcastAddress = None
        else:
            firstUsableIP = startIp.next()
            lastUsableIP = broadcastAddress.previous()
            usableAddresses = totalSubnetAddresses - 2

        model.mask = cidrRange.cidr
        model.subnet_mask = subnetMask
        model.inverted_mask = invertedMask
        model.network_address = startIp
        model.broadcast_address = broadcastAddress
        model.first_usable = firstUsableIP
        model.last_usable = lastUsableIP
        model.total_addresses = totalSubnetAddresses
        model.usable_addresses = usableAddresses

    return render(request, "cidr.html", {"model": model})


def subnet(request):
    model = SubnetModel()
    if request.method == "POST":
        model.ip = request.POST.get("ip", "")
        model.hosts = request.POST.get("hosts", "")

        address, model.ip_error = try_parse_address(model.ip)
        hosts, model.hosts_error = try_parse_hosts(model.hosts)

        if model.ip_error or model.hosts_error:
            return render(request, "subnet.html", {"model": model})

        cidr, model.hosts_error = calculate_cidr(hosts)
        if model.hosts_error:
            return render(request, "subnet.html", {"model": model})

        subnetMask = cidr_to_address(cidr)
        invertedMask = inverted_mask(cidr)
        startIp = logical_and(address, subnetMask)
        endIp = logical_or(startIp, invertedMask)
        broadcastAddress = endIp
        totalSubnetAddresses = 2 ** (32 - cidr)

        # /31 and /32 are too small to give up an address for the network and the broadcast,
        # therefore every address in them is usable.
        if cidr >= 31:
            firstUsableIP = startIp
            lastUsableIP = endIp
            usableAddresses = totalSubnetAddresses
            broadcastAddress = None
        else:
            firstUsableIP = startIp.next()
            lastUsableIP = broadcastAddress.previous()
            usableAddresses = totalSubnetAddresses - 2

        model.mask = cidr
        model.subnet_mask = subnetMask
        model.inverted_mask = invertedMask
        model.network_address = startIp
        model.broadcast_address = broadcastAddress
        model.first_usable = firstUsableIP
        model.last_usable = lastUsableIP
        model.total_addresses = totalSubnetAddresses
        model.usable_addresses = usableAddresses

    return render(request, "subnet.html", {"model": model})


# 192.168.1.0
def try_parse_address(s: str) -> tuple[IpAddress | None, str | None]:
    input: list[str] = s.split(".")
    if len(input) != 4:
        return None, "Invalid IP address!"

    try:
        octets = [int(number) for number in input]
    except ValueError:
        return None, "Invalid IP address!"

    if any(octet < 0 or octet > 255 for octet in octets):
        return None, "Invalid IP address!"

    return (
        IpAddress(
            octet_1=octets[0],
            octet_2=octets[1],
            octet_3=octets[2],
            octet_4=octets[3],
        ),
        None,
    )


def try_parse_hosts(s: str) -> tuple[int | None, str | None]:
    try:
        hosts = int(s)
    except ValueError:
        return None, "Number of addresses must be a whole number!"

    if hosts < 1:
        return None, "Number of addresses must be at least 1!"

    return hosts, None


def calculate_cidr(hosts: int) -> tuple[int | None, str | None]:

    for cidr in range(32, -1, -1):
        total = 2 ** (32 - cidr)

        # A /31 or /32 has no network and broadcast address to set aside.
        if cidr >= 31:
            usable = total
        else:
            usable = total - 2

        if usable >= hosts:
            return cidr, None

    return None, "Too many addresses, the largest subnet is /0!"


def try_parse_range(
    s: str,
) -> tuple[CidrRange | None, str | None]:  # 123.1.1.1/24
    input: list[str] = s.split("/")
    if len(input) != 2:
        return None, "Invalid CIDR range!"

    addr, error = try_parse_address(input[0])
    if error:
        return None, error

    try:
        cidr = int(input[1])
    except ValueError:
        return None, "Invalid CIDR mask!"

    if cidr < 0 or cidr > 32:
        return None, "Invalid CIDR mask!"

    return CidrRange(address=addr, cidr=cidr), None
