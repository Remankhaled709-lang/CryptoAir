// Network: Passenger <-> Government, Passenger <-> Airport, Government <-> Airport,
//          Airport <-> Airline (public key), Passenger <-> Airline (boarding gate)

channel Link extends ned.DelayChannel
{
    delay = 800ms;   // slow on purpose, so you can watch every message travel in Qtenv
}

simple Government
{
    parameters:
        int seed = default(1);                       // only used when specNumbers = false
        @display("i=block/encrypt");
    gates:
        inout toPassenger;
        inout toAirport;
}

simple Passenger
{
    parameters:
        int seed = default(3);                       // only used when specNumbers = false
        string fullName = default("Adam");
        string nationality = default("Egyptian");
        string passportNumber = default("A5520194");
        string expiryDate = default("2031-06-20");   // YYYY-MM-DD
        string flight = default("CP 322");
        string destination = default("London");
        bool tamperPassport = default(false);        // attacker edits the passport after issue
        bool impostor = default(false);              // someone who does NOT know the secret key x
        bool tamperTicket = default(false);          // passenger edits the ticket after the airport signed it
        @display("i=block/user");
    gates:
        inout toGovernment;
        inout toAirport;
        inout toAirline;
}

simple AirportGate
{
    parameters:
        int seed = default(2);                       // only used when specNumbers = false
        string currentDate = default("2026-12-05");  // "today" for the expiry check
        string seat = default("22D");
        @display("i=block/routing");
    gates:
        inout toGovernment;
        inout toPassenger;
        inout toAirline;
}

simple Airline
{
    parameters:
        @display("i=block/plane");
    gates:
        inout toAirport;
        inout toPassenger;
}

network CryptoAirNetwork
{
    parameters:
        bool specNumbers = default(true);   // true: textbook numbers of the brief (p=5, q=11, H=19 ...)
    submodules:
        government: Government {
            @display("p=100,80");
        }
        passenger: Passenger {
            @display("p=100,260");
        }
        airport: AirportGate {
            @display("p=360,110");
        }
        airline: Airline {
            @display("p=360,260");
        }
    connections:
        passenger.toGovernment <--> Link <--> government.toPassenger;
        passenger.toAirport <--> Link <--> airport.toPassenger;
        government.toAirport <--> Link <--> airport.toGovernment;
        airport.toAirline <--> Link <--> airline.toAirport;
        passenger.toAirline <--> Link <--> airline.toPassenger;
}
