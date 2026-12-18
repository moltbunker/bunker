package main

// The Moltbot head as drawn for the terminal. Each cell is seven characters:
// p and a colour for a pixel, e and a colour for a pixel of an eye, or blank.
// Two rows of pixels make one line of text.

// 48 by 34 pixels, for setup and the opening of the full-screen view.
var logoLarge = []string{
	"                                                                                                                                                                                                                                       pcc534b",
	"                                                                             pdb6053pdc6053                                                                                                                                     pcd534apcb524apc95249",
	"                                                                             pdc6053pdb5f52pd95f52                                                                                                                       pcc534bpcc5349pca524a",
	"                                                                                           pd95e51pd85e50                                                                                                         pcd544bpcc5349                            pc24c46pc04b45pbe4b45pbd4a45",
	"                                          pde6253pdd6254pdd6153pdb6053pda6052                     pd95d51pd75d51                                                                                           pcd534bpcc534apcc5249              pc44d46pc34d47pc14d46pbf4c45pbd4b45pbc4a44",
	"                                          pde6254pda6052pc3564bpda5f52pdb5f52pda5f52              pd85c50pd75c50                                                                                           pcc534apca524a              pc44e47pc34e47pbf4c45p73302fp371a1cp6e2e2dpba4943pb84843",
	"                                   pdd6153pdd6153p4d2524p120d11p2e181apa64a41pda5e52pd85d50              pd75c50pd55a4f                            pd2564cpd2574dpd0574d                                   pcb534apc95249       pc44e47pc44e47pbc4b44p421e1fp120d11p120d11p180f13pb34641pb54642",
	"                                   pdc6054pd25d50p130d11p120d11p120d11p160f12p9c453dpd85d51pd75b50       pd65b4fpd55a4epd55a4fpd4594epd3594epd3584epd2584dpd1574dpd1564cpd0564cpcf554cpcf544bpce544bpcc524apca5249pc75047pc54e48pc44e47pc24d47p4f2324p120d11p120d11p120d11p120d11p993d39pb54541",
	"                                   pdc6054pc4564bp120d11p120d11p120d11p120d11p1b1114pb85047pd75c50pd55a50pd55b4fpd55a4fpd45a4fpd4594epd3584epd2584dpd1574dpd1564dpd0564cpcf554cpcf554bpce544bpcc534apca524apc85149pc75048pc54f47pc34e47p8d3a36p120d11p120d11p120d11p120d11p120d11p8f3836pb44541",
	"                                   pdb5f54pca594dp120d11p120d11p120d11p120d11p3c1e1epb34e45pd75b50pd65b4fpd55a4fpd45a4fpd4594epd3584epd2584dpd2574dpd1574dpd0564cpd0554cpcf554bpce544bpcd534apcb524apc95149pc75048pc54f48pc34e47pc14d46pbe4b45p803532p1e1215p120d11p120d11p120d11p943a38pb24440",
	"                                   pda6052pda5f52p1a1014p120d11p120d11p622d2bpd35b4fpd75c50pd65b4fpd55a4fpd55a4fpd4594epd3594epd2584epd2574dpd1574dpd0564cpd0554cpcf554cpce544bpcd534bpcb524apc95149pc75048pc54f48pc44e47pc24d46pc04c46pbe4b45pbc4a44pa5413dp2d1719p120d11p120d11pa7413dpb04340",
	"                                   pda5f50pda5f52p422121p120d11p612d2bpd75c50pd75c50pd65b50pd55a4fpd55a4fpd4594epd3594epd3584epd2574dpd1574dpd1564cpd0564cpcf554cpce544bpcd544bpcb534apca5149pc85049pc64f48pc44e47pc24d46pc04c46pbe4b45pbc4a44pbb4944pb94843pa9423ep2c1619p2c1619pb14440pae423f",
	"                                          pda5e52p7d3934p3d1e1fpd45b4fpd75c50pd65b50pd65b4fpd55a4fpd4594epd3594epd3584epd2584dpd1574dpd1564dpd0564cpcf554cpcf554bpce544bpcc534apca5249pc85149pc65048pc44f47pc24d47pc14c46pbf4b45pbd4a44pbb4944pb94843pb74742pb54641pa03e3bp752f2epb0433fpae423e",
	"                                          pda5e51pc9574cpb64f46pd75c50pd65b50pd65b4fpcb564cpa74840pb84e45pd3584epd2584dpd2574dpd1564dpd0564cpcf554cpcf554bpae4741pcc534apca524apc85149pc75048pc54f47pc34e47pa7443ep5d2828p421e1fp5c2827pa1403cpb84742pb64642pb44541pb24440pb0433fpad423e",
	"                                                 pd85d51pd75c50pd75b50pd65b4fp803834p1b1114p120d11p120d11p391c1dp95403apd0564dpd0564cpd0554cpcf554bpce544bp612928pcb524apc95149pc75048pc54f48pb94a44p612a29p160e12p120d11p211316p451f20p431e20p803332pb44541pb24440pb04340paf423fpac413e",
	"                                                 pd75c50pd75c50pd65b4fpaa4941p8f3f39pab4941p562625p180d11p120d11p120d11p381c1dp8f3d38pc9534apa2433epb94b44p1b0e11pbb4c45p7c3432p943d39p662c2ap1f1215p120d11p150d11p1f0e12p240f13p512122p9e3e3apaf443fpb24440pb14440paf423fpad413epab403e",
	"                                          pd75c50pd75c50pd65b50pd55b4fpd55a4fpa5463fp351719p260d12p2f0e12p2d0e13p190d11p120d11p120d11p150e12p682d2cp72302dp170c10p6c2d2bp692d2cp120d11p120d11p130d11p230e12p370f14p370f13p2f0e12p240d11p200e12p742e2dpb14440paf433fpad423epac413epaa3f3dpa63e3c",
	"                                   pd55b50pd75c50pd65b50pd65b4fpd55a4fp8b3c37p200e12p2a0e12p3b0f13p490f14p4f1015p4c1015p350f13p210e12p241115p7c3431p1f0f13p170c10p1a0d11p702e2cp37181bp230e12p3b0f14p4f1015p6c1519p5f1317p481014p370f13p250d11p1a0c10p632727pae423fpac413epaa403dpa83f3cpa63e3cpa43d3b",
	"                                   pd75b50pd65b50pd65b4fpd55a4fp913e38p1b0d10p250d12p3a0f13p581116ec12725ef3322cee12e29p81191bp450f14p2d0e12p1d0d11p170c10p170c10p170c10p1a0c10p260d12p3c0f14p621317edc2d29efa342def7332dpa52121p491015p310e13p1f0d11p180c10p602627paa403dpa93f3dpa73e3cpa53d3bpa43c3apa13b38",
	"                            pd75b50pd75c50pd65b4fpd55a4fpa1453ep1b0e11p1c0c10p2c0e12p460f14pb32423efa342defa342defa342def1322cp5b1216p370e13p220d11p180c10p170c10p170c10p1c0c10p2c0e12p460f14pb82523efa342defa342defa342def9342dp6a1518p3a0f13p230d11p180c10p170c10p582324pa63e3cpa53d3bpa43c3apa23c3apa13b39p9f3937p9d3937",
	"                     pd75c4fpd75c50pd65b50pd55a4fpae4a42p211013p170c10p1d0c11p2f0e12p4a1015ed52c28efa342defa342defa342defa342dp77171ap3b0f13p230d11p180c10p170c10p170c10p1c0d11p2e0e12p490f14ecb2926efa342defa342defa342defa342dp7e191bp3c0f14p240d11p190c10p170c10p170c10p491d1fp9f3b39pa33c3apa13b39pa03a38p9e3937p9c3836p9b3735",
	"       pd85d50pd85c50pd75c50pd65b50pd55b4fpb14b43p251215p170c10p170c10p1c0c11p2c0e12p450f14pae2322efa342defa342defa342deee312bp581216p360f13p240e12p572826p823b36p743430p38191ap290d12p420f14p921d1eefa342defa342defa342dee6302ap561116p360e13p210d11p180c10p170c10p170c10p170c10p321618p8d3433pa03a38p9e3937p9d3937p9b3735p993735",
	"                     pd65a50pd65b4fpb24c44p231114p170c10p170c10p170c10p190c10p250d11p390f13p541115pb62523ee9302aed62c28p79181ap430f14p43181apb45046pd96154pd76053pd65f52pd35d51p903e38p3f1317p4a1015p8f1d1dec72926pb82523p661418p410f14p2c0e12p1d0c11p170c10p170c10p170c10p170c10p170c10p592223p9f3a38p9d3937p9c3836p993635p973634",
	"              pd55a50pd65b4epd55a4fpc55349p221114p170c10p170c10p170c10p170c10p1d0d11p290d12p3a0f13p470f14p4e1015p4b1014p400f14p49191cp9a453ep552927p341b1cp2b1819p311a1bp4b2524p97443dpbc5148p541d1fp410f14p470f14p450f14p3c0f13p2d0e12p200d11p180c10p170c10p170c10p170c10p170c10p1e0e12p923634p9d3937p9c3836p9a3735p993634p973634p953432",
	"       pd65c50pd65b4fpd55a4fpd55a4fpd4594ep8a3b36p170c10p170c10p170c10p170c10p180c10p1d0d10p250d12p2d0e12p310e13p2f0e12p41181bpb95348p1b1114p120d11p120d11p120d11p120d11p120d11p130e11pb04d45pc6554bp592323p2c0e12p2b0e12p250d11p1e0d11p190c10p170c10p170c10p170c10p170c10p170c10p6b2829p9e3937p9c3836p9b3735p993735p983634p953533",
	"              pd55a4fpd4594epd4594epd3594epd3584ep662c2ap170c10p170c10p170c10p170c10p170c10p190c10p1c0c10p1e0d11p461e1epc6584dpc5584dp130d11p120d11p120d11p120d11p120d11p120d11p120d11pa1473fpcc574dpc7554bp612928p1c0c11p190c10p180c10p170c10p170c10p170c10p170c10p190d11p632626p9e3937p9d3836p9b3836p993735p983634p963532",
	"                     pd4594epd3594epd3584epd2584dpd0574dp7a3430p1d0e12p170c10p170c10p170c10p170c10p281315p79322fpd05a4fpd75f53pd55e52p66302dp120d11p120d11p120d11p120d11p120d11p452121pca564dpca564cpc9554cpc6534ap8d3634p4c1f20p221013p170c10p170c10p1c0e11p431b1dp843130p9e3937p9d3937p9b3836p9a3735p983634p963432p953533",
	"                     pd35a4dpd1574dpd1574dpd1574dpd1564dpd0564cpbe4e46p843733p6d2e2cp78322fp9b3f3apc55048pc65048pd55d51pd55e52pd45d51pd25c50p883d38p2a1719p120d11p1e1215p6f322fpc6554bpca564cpc9554bpc7544bpc6534apab403epa83f3cpa63e3cp983937p933735p9f3a38pa03a38p9f3a38p9d3937p9c3836p9a3735p983634p963534",
	"                                          pd1574cpd0554bpcf554cpcf554bpce544bpcc534apcb524apc95149pc75048pc54f47pd15a50pd35d51pd25c50pd15b50pcf5a4fpcc584epa74941pc5544bpca564cpc9554cpc8544bpc7544apc6534apbf4e47pa93f3dpa73e3cpa53d3bpa43c3apa23b39pa13b39p9f3a38p9d3937p9c3836p9a3735p983634",
	"                                                               pcd534bpcd534bpcb524apc95149pc75048pc54f48pc34e47pc7524apd15b50pd05a4fpcf5a4fpce594epcc584dpcb574dpca564cpc9554cpc8544bpc6534apc5524apc35149paf4440pa73e3cpa63d3bpa43c3apa23c3apa13b39p9f3a38p9e3937p9c3836p9a3736p993535",
	"                                                                             pca5149pc75048pc64f48pc44e47pc24d46pc04c46pc65249pce594epcd584epcc574dpcb564dpca564cpc8554bpc7544bpc6534apc55249pc25048pb14541pa83e3cpa63d3bpa43d3bpa33c3apa13b39pa03a38p9e3937p9c3836p9b3735",
	"                                                                                           pc44e48pc24d46pc04c46pbf4b45pbd4a44pbe4c45pc55149pc9554cpc9554cpc8544bpc7534apc5524apc15048pb84944pac413epa83f3cpa63e3cpa53d3bpa33c3apa23b39pa03a38p9f3a37",
	"                                                                                                                pbd4b44pbb4a44pb84842pb74742pb64642pb64742pb64742pb44641pb04440pac413epaa403dpa83f3dpa63e3cpa43d3bpa33c39pa13a38",
	"                                                                                                                                                                 pb0413fpab403d",
}

// 30 by 22 pixels, for help and the top of the full-screen view.
var logoSmall = []string{
	"                                                                                                                                            pcc534a",
	"                                                 pdb6053pda5f51                                                                      pcc534bpcc524a",
	"                            pde6153pdd6052              pd95e51pd85c51                                                        pcd524bpcb524a              pc24d46pbf4c45pbc4944",
	"                     pde6155pd65e51pbc5349pdb5f52pd95e52       pd75c50                                                        pcc524apcc5348       pc44e46p9c3f3bp562625paa433f",
	"                     pdd6153p6c322ep120d11p562927pd55c50pd85d50pd65b50pd65b50pd5594fpd3584epd2584dpd1564dpcf554cpce544apcc524bpca524a       pc44e47p933c38p170f12p120d11p702f2dpb54642",
	"                     pdd6153p4f2625p120d11p120d11p69302dpd65c50pd65b4epd55a4fpd4594epd3584epd1574dpd0564cpcf554cpce544bpcb524apc85149pc54f48pc14d46p2d1719p120d11p120d11p612828pb34440",
	"                     pdb5f51p5a2b29p120d11p321a1bpb64f45pd65b50pd55a4fpd4594epd3584epd2574dpd1564cpd0554cpce544bpcc534apc95149pc64f48pc34e47pc04c46pae4540p3d1c1ep120d11p6a2c2bpb14340",
	"                     pda5f51p7e3934p2b1719pc6554bpd65b50pd55a4fpd4594fpd3584epd2574dpd1574dpd0564cpcf554bpcc534bpc95249pc65048pc34e47pc04c46pbd4b45pba4944pb24641p3b1b1dp8a3634pae433f",
	"                            pbf5349pa84941pd75c50pd65b4fpc4534apd2584epd2584dpd1574dpd0564cpcd544bpc45048pca524apc75048pc44f47pb14741p7c3331p953c38pb84843pb54642pa8413dpae423f",
	"                            pd75c51pd75c50pc4544ap572827p241417p2a1619p853935pcd554bpcd544bpae4841p9c403bpc24e47pbe4d46p702f2ep1a1014p1e1114p5b2727p8a3735pb34541pb0433fpac413e",
	"                            pd75b50pd65b50pcc574cp8f3c37p361517p260e12p150d11p281518p592827p73302ep5a2626p512524p1d1114p170e12p2d0f13p2c0e12p2b1115p823332pb04440pad423fpaa403dpa73e3c",
	"                     pd65b4fpd65b50pd55a4fp72312ep270d12p440f14p7e1a1bp671519p2e0e13p431c1dp201013p180c10p481e1fp2b0e13p5b1317p9c201fp6d1619p360e13p1e0d11p762e2dpab413epa83f3dpa63d3bpa33d3a",
	"              pd85c51pd75c50pd65b4fp843934p1b0c10p370f13paa2321efa342def7332dp6e1619p2b0e12p180c10p170c10p200d11p420f14eda2d28efa342def2322cp551216p250d11p190d11p732c2cpa63e3cpa43c3apa13b39p9f3a37",
	"       pd85b50pd75c50pd65b4fp97413bp190d11p1c0d11p3b0f13ec82926efa342defa342dp8a1c1dp2d0e12p200f13p291416p200d11p440f14ee7302aefa342def9342dp5d1317p260d11p170c10p180c10p622627pa13b39p9f3a38p9d3937p9b3736",
	"       pd75d50pd55a4fpa4463fp1c0e12p170c10p190c10p2f0e13p6e1619ed42b27pbe2724p4b1015p6e2e2cpcb5b4fpd25d51pa84a42p4f1b1dp77181aec32825p901d1ep3c0f13p1f0d11p170c10p170c10p170c10p792d2dp9d3937p9b3735p983533",
	"       pd65b4fpd55a4fpbc4f47p1f0f13p170c10p170c10p1e0d11p310e13p3f0f14p3c0f13p6c2c2bp412121p140e12p120d11p2d181apa84a42p622524p3a0f13p340e13p230d11p180c10p170c10p170c10p2e1417p9b3836p9c3836p993735p973533",
	"       pd75b4fpd45a4epd3594ep8f3d37p190d11p170c10p170c10p1a0c10p1f0d11p74322fpb75248p120d11p120d11p120d11p120d11p863c37pc8554cp612928p1b0d11p180c10p170c10p170c10p2a1316p8b3332p9c3836p9a3735p973533",
	"              pd3584dpd2584dpd1574dpa1433dp4d2121p3c1b1cp5b2726pa2423cpd55e52pd55e52p783732p170f13p120d11p522626pc5544bpc9554cpc04f48p923736p652728p582223p6e2a2ap9a3837p9d3937p9a3735p973633p953633",
	"                            pd0564cpcf554bpce544bpcb534apc85149pc54f48pd15b50pd25c50pd05a4fpbd5249pad4b43pca564cpc8554bpc6534apb94a44pa73e3cpa53d3bpa23c3apa03a38p9d3937p9b3836p983534",
	"                                          pcb524bpc85148pc65048pc34e47pc55048pcf594fpcd584epcb574dpc9554cpc7544bpc5534apbf4e47paa403dpa53d3bpa33c3apa03b39p9d3837p9c3836",
	"                                                               pc04c45pbd4b44pbd4b45pc25048pc45249pc35149pbf4e47pb54742pa9403dpa63d3bpa33c3apa13a39p9e3a38",
	"                                                                                    pb44540pb34540pb0433fpab403dpa83f3dpa63e3c",
}

// The same head in letters, for terminals without colour. O marks the eyes.
const logoPlain = `            #                      ##
            ####                 ###     #
       #####   ##               ##   ###++##
      ##..:+##  ##             ##  ##+.   ++
      #:    .#######################:     .++
      #:    :########################:.   :++
      ##  :###########################++. ++
       #+####+++########+######+:..:++++++++
       ####+::    .:+##+ #++:.     .:+++++++
      #####+.         :   :     .    .:++++++
     #####.   .OOOO:         .OOOO+.    :++++++
  ######:    .OOOOOO.        :OOOOO.      :+++++++
  ####:       .OOOO. .+###+:..:OOO.         +++++:
 #####+            .:       ++.            :+++++::
   #####:        .+#+       +##+.        :+++++++
    ######+:::++######:. .:#####++++::++++++++
         ######################++++++++++++
             ################++++++++++
                    ++++++++++++`
