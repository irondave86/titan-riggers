/*
  TITAN GALLERY LIST  (gallery-data.js)
  -------------------------------------
  To ADD A PHOTO: upload the photo file to the site (same folder as the other
  photos), then add one line to the "photos" list below:
      { src: "FILE-NAME.jpeg", caption: "Short description of the photo" },
  Keep the comma at the end of each line. Photos show in the order listed.

  Thumbnails: the grid shows the small copy in the thumbs folder with the
  same file name (thumbs/FILE-NAME.jpeg), and the lightbox opens the full
  photo. Make the thumbnail with:  sh build_thumbs.sh FILE-NAME.jpeg
  If there is no thumbnail, the full photo is shown instead, so one file
  still works. To use a thumbnail with a different name, add
      thumb: "thumbs/OTHER-NAME.jpeg"
  to that photo's line.

  To ADD A TIME-LAPSE OR VIDEO: add one line to the "videos" list below.
    YouTube video (best for long time-lapses):
      { youtube: "https://youtu.be/VIDEO-ID", caption: "Short description" },
    Video file on the site (short clips only, under 25 MB):
      { mp4: "clip-name.mp4", poster: "clip-poster.jpeg", caption: "Short description" },
    "poster" is optional; it is the still picture shown before play.
  The "Videos / Time-lapse" section stays hidden while the videos list is empty.

  See HOW-TO-ADD.md for step-by-step instructions.
*/
window.TITAN_GALLERY = {
  photos: [
    { src: "job-forklift-pulling-wrapped-machine.jpeg", caption: "Counterweight forklift pulling a shrink-wrapped machine out of a warehouse door during machinery moving" },
    { src: "job-forklift-long-white-unit.jpeg", caption: "Forklift moving a long white industrial unit with a jib crane across a plant lot" },
    { src: "job-forklift-jib-green-press.jpeg", caption: "Forklift with a jib hoisting a green press beside an orange gantry inside a warehouse during press moving" },
    { src: "job-gantry-tipping-green-machine.jpeg", caption: "Orange gantry tipping a large green machine onto cribbing during a rigging job" },
    { src: "job-press-gold-flywheel.jpeg", caption: "Forklift with a jib lifting a green press with a gold flywheel, with a gantry behind, during press moving" },
    { src: "job-tarped-cnc-crew.jpeg", caption: "Forklift moving a tarped CNC machine outside a building while a Titan crew member guides it with a chain" },
    { src: "IMG_0018.jpeg", caption: "Flatbed trailer at an industrial building with a forklift and a wrapped machine ready to unload" },
    { src: "IMG_5959.jpeg", caption: "Forklift operator moving a wrapped industrial machine onto a flatbed trailer" },
    { src: "IMG_5963.jpeg", caption: "Forklift setting a wrapped machine tool onto timbers outside an industrial building" },
    { src: "20261028_122548.jpeg", caption: "Forklift moving a plastic-wrapped machine across a warehouse floor" },
    { src: "20261028_122756.jpeg", caption: "Forklift pushing a wrapped machine through a warehouse dock door" },
    { src: "20261028_122811.jpeg", caption: "Forklift pulling a wrapped machine out of a warehouse dock door" },
    { src: "4215.jpeg", caption: "Crew member guiding a forklift that is carrying a covered machine outside a plant" },
    { src: "IMG_0196.jpeg", caption: "Large machine on skates inside a shop, with a forklift and chain attached" },
    { src: "IMG_0317.jpeg", caption: "Flatbed truck loaded with a forklift and industrial machines" },
    { src: "IMG_6009.jpeg", caption: "Forklift lifting a large industrial machine frame beside a flatbed trailer" },
    { src: "IMG_6015.jpeg", caption: "Heavy machine bases strapped to a step-deck trailer in an industrial yard" },
    { src: "IMG_6031.jpeg", caption: "Heavy forklift carrying a large blue industrial machine in a plant yard" },
    { src: "IMG_6079.jpeg", caption: "Forklift unloading industrial equipment from a flatbed beside a large air-handling unit" },
    { src: "IMG_6087.jpeg", caption: "Row of large industrial machines inside a warehouse, with a forklift alongside" },
    { src: "IMG_6089.jpeg", caption: "Large industrial machine on a flatbed trailer staged at a warehouse door" },
    { src: "IMG_6176.jpeg", caption: "Forklift positioning a machine tool on a pallet inside an industrial building" },
    { src: "IMG_6190.jpeg", caption: "Forklift carrying a large white machine tool across an industrial yard" },
    { src: "IMG_6512.jpeg", caption: "Worker welding a steel frame inside an industrial building" },
    { src: "IMG_6515.jpeg", caption: "Worker welding a steel stair landing inside an industrial building" },
    { src: "IMG_6522.jpeg", caption: "Worker welding a square steel tube onto a column inside a plant" }
  ],

  videos: [
    // Add time-lapse or video lines here, for example:
    { mp4: "timelapse-four-forklift-platform-lower.mp4", poster: "timelapse-four-forklift-platform-lower-poster.jpeg", caption: "Synchronized 4-Forklift Platform Lowering (Time-Lapse): Four heavy forklifts working in unison to lower a large multi-level steel platform to the floor inside an industrial facility." },
    { mp4: "timelapse-steel-rigging.mp4", poster: "timelapse-steel-rigging-poster.jpeg", caption: "Structural Steel Rigging Time-Lapse: Titan's crew handling and lowering heavy structural steel framing inside an industrial facility." },
    // { youtube: "https://youtu.be/VIDEO-ID", caption: "Time-lapse of a machine move" },
  ]
};
